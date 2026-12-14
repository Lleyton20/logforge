#ifndef LOGFORGE_H
#define LOGFORGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* LogForge: streaming auth-log parser and brute-force detector.
 *
 * Ownership rules (the whole codebase follows these):
 *  - lf_ht owns the key strings and failure-timestamp buffers in its slots.
 *  - lf_analyzer owns its two hash tables and its alert array (including
 *    each alert's ip string).
 *  - lf_event is a plain value with fixed-size buffers; copying it is safe.
 *  - Every allocation is checked; functions that can run out of memory
 *    return false/NULL instead of aborting.
 */

#define LF_MAX_HOST 64
#define LF_MAX_SERVICE 32
#define LF_MAX_USER 64
#define LF_MAX_IP 48 /* longest IPv6 text form is 45 chars + NUL */

/* Syslog timestamps carry no year; this is assumed unless --year is given. */
#define LF_DEFAULT_YEAR 2026

/* ------------------------------------------------------------------ */
/* Parsed event                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    int64_t timestamp; /* seconds since 1970-01-01 (civil time, no TZ) */
    char host[LF_MAX_HOST];
    char service[LF_MAX_SERVICE];
    char user[LF_MAX_USER];
    char ip[LF_MAX_IP];
    bool success; /* true = accepted, false = failed */
} lf_event;

/* Parse one sshd-style syslog/auth line. `line` need not be NUL-terminated
 * beyond `len` bytes; embedded NULs / control bytes make it malformed.
 * Returns false for malformed or unrecognised lines (never crashes,
 * never reads past `len`). On success `out` is fully populated. */
bool lf_parse_line(const char *line, size_t len, int syslog_year,
                   lf_event *out);

/* Format a timestamp as "YYYY-MM-DD HH:MM:SS" into buf. Returns buf. */
char *lf_format_ts(int64_t ts, char *buf, size_t cap);

/* ------------------------------------------------------------------ */
/* Hash table: open addressing, linear probing, FNV-1a                 */
/* ------------------------------------------------------------------ */

typedef struct {
    char *key; /* owned by the table; NULL when slot is empty */
    uint64_t hash;
    bool occupied;
    long attempts;
    long failures;
    long successes;
    int64_t first_seen;
    int64_t last_seen;
    bool has_time;
    /* Ring buffer of recent failure timestamps (sliding window).
     * fail_times[fail_head] is the oldest of fail_len entries. */
    int64_t *fail_times;
    size_t fail_head;
    size_t fail_len;
    size_t fail_cap;
    bool alerted; /* already alerted for the current burst */
} lf_entry;

typedef struct {
    lf_entry *slots;
    size_t cap; /* always a power of two */
    size_t len; /* occupied slots */
} lf_ht;

uint64_t lf_hash_str(const char *s); /* FNV-1a 64-bit, exposed for tests */

/* initial_cap is rounded up to a power of two (minimum 8). */
bool lf_ht_init(lf_ht *ht, size_t initial_cap);
void lf_ht_free(lf_ht *ht);
/* Returns the entry for key, inserting a zeroed one if absent.
 * NULL only on allocation failure. Pointer is invalidated by the next
 * insertion that triggers a resize. */
lf_entry *lf_ht_get_or_insert(lf_ht *ht, const char *key);
lf_entry *lf_ht_lookup(lf_ht *ht, const char *key);

/* ------------------------------------------------------------------ */
/* Analyzer: counters + sliding-window brute-force detection           */
/* ------------------------------------------------------------------ */

typedef struct {
    char *ip; /* owned */
    int64_t window_start; /* oldest failure in the triggering window */
    int64_t window_end;   /* failure that crossed the threshold */
    long failures;        /* failures inside the window at trigger time */
} lf_alert;

typedef struct {
    long threshold;          /* failures needed to alert (>= 1) */
    int64_t window_seconds;  /* sliding-window width */
    int syslog_year;
    bool live_alerts;        /* print each alert to stderr as it fires */

    lf_ht ips;
    lf_ht users;
    lf_alert *alerts;
    size_t alerts_len;
    size_t alerts_cap;

    long total_lines;
    long parsed;
    long malformed;
    long successes;
    long failures;
    int64_t first_ts;
    int64_t last_ts;
    bool has_ts;
} lf_analyzer;

bool lf_analyzer_init(lf_analyzer *a, long threshold,
                      int64_t window_seconds, int syslog_year);
void lf_analyzer_free(lf_analyzer *a);

/* Record one parsed event (updates counters, may raise an alert).
 * Returns false only on allocation failure. */
bool lf_analyzer_record(lf_analyzer *a, const lf_event *ev);

/* Feed one raw line: counts it, parses it, records it or counts it as
 * malformed. Returns false only on allocation failure. */
bool lf_analyzer_feed_line(lf_analyzer *a, const char *line, size_t len);

/* Stream a whole file line-by-line with getline(); the file is never
 * loaded into memory. Returns false on allocation or read error. */
bool lf_analyzer_feed_stream(lf_analyzer *a, FILE *in);

/* ------------------------------------------------------------------ */
/* Reporting                                                           */
/* ------------------------------------------------------------------ */

/* Write s to out as a JSON string body (without surrounding quotes),
 * escaping quotes, backslashes and control characters. */
void lf_json_escape(FILE *out, const char *s);

/* Same escaping into a bounded buffer; always NUL-terminates when
 * cap > 0. Returns the number of bytes the full escaped form needs
 * (excluding NUL), so callers can detect truncation. */
size_t lf_json_escape_buf(char *dst, size_t cap, const char *src);

void lf_report_human(FILE *out, const lf_analyzer *a, size_t top_n);
void lf_report_json(FILE *out, const lf_analyzer *a, size_t top_n);

#endif /* LOGFORGE_H */
