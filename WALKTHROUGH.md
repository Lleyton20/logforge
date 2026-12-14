# LogForge Walkthrough

How to explain and defend this project in an interview. Read the code
in this order: `include/logforge.h` → `src/hash_table.c` →
`src/parser.c` → `src/analyzer.c` → `src/report.c` → `src/main.c`.

## The 30-second pitch

"LogForge is a streaming SSH auth-log analyzer in C11 with no
dependencies. It reads logs line by line so memory doesn't grow with
file size, keeps per-IP and per-user counters in a hash table I wrote
from scratch, and detects brute-force bursts with a true sliding
window — ten failures from one IP inside five minutes raises an
alert live, mid-stream. It emits a text report or JSON, it's clean
under AddressSanitizer and UBSan including leak checks, and it
processes about 700k lines a second on the VM I benchmarked on."

## Core ideas to be able to explain cold

### 1. Why streaming?
Loading the whole file means memory scales with input and you can't
alert until EOF. `getline()` gives one line at a time; all state is
incremental (counters, first/last seen, failure windows). Memory is
O(unique IPs + unique users), independent of file size. Tradeoff: no
second pass, so every statistic must be maintainable online — that's
why top-talkers is computed from the counters at the end.

### 2. The hash table (`src/hash_table.c`)
- Open addressing + linear probing over a power-of-two array, so the
  bucket index is `hash & (cap - 1)` instead of a modulo.
- FNV-1a 64-bit: XOR each byte, multiply by a large odd prime. Cheap
  and spreads short, similar keys (IPs differing in the last octet)
  well enough.
- Grow at 70% load: allocate double, rehash every entry by its stored
  hash (no re-hashing strings), move entry structs wholesale so owned
  pointers (key string, ring buffer) transfer without copying.
- No delete operation → no tombstones; an empty slot ends a probe.
- vs chaining: chaining tolerates high load and deletion but costs a
  pointer chase and an allocation per node. Here entries are never
  deleted and the hot path is insert-or-increment, so a flat array
  wins on cache locality.
- Gotcha to mention: `get_or_insert` returns a pointer into the
  array, which a later resize invalidates. The analyzer re-looks-up
  rather than holding pointers across inserts, and the header
  documents the invalidation.

### 3. Sliding-window detection (`src/analyzer.c`)
- Each IP entry has a ring buffer of recent failure timestamps.
- On a failure at time *t*: evict from the front while
  `oldest < t - window`, push *t*, and if the buffer holds
  ≥ threshold timestamps, alert. The window is the inclusive
  interval `[t-window, t]` — the boundary tests pin this down
  (span 300s alerts with a 300s window, 301s does not).
- Eviction is amortised O(1): each timestamp enters and leaves once.
- One alert per burst via an `alerted` flag that resets when the
  window drains below threshold; otherwise a 1,000-attempt burst
  would emit 991 alerts.
- Why not fixed buckets (per clock minute)? A burst straddling a
  bucket boundary splits across two buckets and can stay under
  threshold in both. The sliding window has no blind seam.
- Memory per IP is bounded by failures inside one window because
  old timestamps are evicted as the stream advances.

### 4. Defensive parsing (`src/parser.c`)
Log files are untrusted input — attackers control usernames and
timing. So: the parser takes `(pointer, length)`, allocates nothing,
never reads past the buffer, rejects binary/control bytes and
embedded NULs before scanning, bounds every field copy, and returns
"malformed" instead of failing. Tests feed it empty lines, 1 MB
lines, binary garbage, and missing fields.
- Timestamps: syslog has no year or timezone, so `--year` supplies
  the year and everything is civil-time epoch seconds via the
  days-from-civil algorithm (no `mktime`, no TZ database, exact
  leap-year handling). ISO timestamps parse too.
- A real bug the tests caught: PAM lines contain `ruser=` before
  `user=`, and a naive substring search for `user=` matched inside
  `ruser=` and extracted an empty user. Fix: search for `" user="`.
  Good story for "why tests matter."

### 5. Memory ownership
One rule set, written in the header: tables own key strings and ring
buffers; the analyzer owns tables and alerts; events are plain
values. Every allocation is checked and failure propagates as
`false`/`NULL` up to `main`, which exits 1 — no aborts, no partial
state. `make asan` runs the full suite plus a 20k-line demo under
ASan/UBSan/LeakSanitizer; CI does the same on every push, plus gcc
and clang `-Werror` builds.

### 6. JSON without a library (`src/report.c`)
Hand-rolled emitter with a real escaping function: quotes,
backslashes, `\n`/`\t`/etc., and `\u00XX` for other control
characters; UTF-8 passes through. Live alerts go to stderr so JSON
on stdout is never polluted. CI pipes `--json` output through
`python3 -m json.tool` to prove validity.

## Numbers you can quote (all measured, none invented)
- 10,743 test checks across 11 groups, 0 failures; ASan/UBSan/LSan
  clean on tests and demo.
- Benchmark: 1M synthetic lines / 95.7 MB, median 1.42s ≈
  **700k lines/sec, 64 MiB/sec** (AMD EPYC 9D25 VM, gcc 13.3 -O2;
  three runs ranged 561k–807k lines/sec on shared CPU).
- Demo: 5,000 synthetic lines → 2 alerts, exactly the 2 planted
  bursts; scattered-failure IPs with similar totals did not alert.

## Honest limitations (say these before they ask)
- sshd/PAM formats only; no journald/Windows/generic syslog.
- No timezone handling; syslog year is assumed; New-Year-spanning
  logs glitch at the boundary.
- Per-IP detection only — a distributed attack (many IPs, one
  account) needs per-user windows too; that's the natural next step,
  and the ring buffer already lives on the shared entry struct, so
  it's a small change.
- Assumes roughly non-decreasing timestamps.
- Single-threaded; substring scanning, not a regex/SIMD parser.
- Detection and reporting only — no banning/response (that's
  fail2ban's layer).

## Likely questions and short answers
- *"What if the same IP is behind NAT with real users?"* — Threshold
  and window are tunable; successes are reported alongside failures
  so an operator can judge. Alerting ≠ banning.
- *"How does it handle a log that doesn't fit in RAM?"* — It streams;
  only per-key state is kept. A log with millions of unique IPs grows
  the table, which is inherent to exact counting; approximate
  counting (Count-Min Sketch) is the tradeoff if that ever mattered.
- *"Why C?"* — The point was manual memory management, data
  structures from scratch, and sanitizer discipline — the skills
  systems/security roles screen for. Zero dependencies also means it
  builds anywhere with `make`.
- *"What would you do next?"* — Per-user windows for distributed
  attacks, a `--follow` tail mode, and a fuzz target for the parser
  (libFuzzer) since it eats untrusted input.
