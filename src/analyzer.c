#include "logforge.h"

#include <stdlib.h>
#include <string.h>

/* Sliding-window brute-force detection.
 *
 * Each IP entry keeps a ring buffer of its recent failure timestamps.
 * On a new failure at time t we first evict timestamps older than
 * t - window (the window is the inclusive interval [t-window, t]),
 * then push t. If the buffer now holds >= threshold timestamps the
 * IP is brute-forcing and we raise one alert per burst: the entry's
 * `alerted` flag suppresses repeats until the window drains below
 * the threshold again, after which a fresh burst alerts afresh.
 *
 * Memory is bounded by the failure rate inside one window, not by
 * file size: old timestamps are evicted as the stream advances.
 * Timestamps are assumed roughly non-decreasing, as in real logs;
 * a badly out-of-order line can only delay eviction, never crash.
 */

bool lf_analyzer_init(lf_analyzer *a, long threshold,
                      int64_t window_seconds, int syslog_year)
{
    memset(a, 0, sizeof *a);
    a->threshold = threshold < 1 ? 1 : threshold;
    a->window_seconds = window_seconds < 0 ? 0 : window_seconds;
    a->syslog_year = syslog_year;
    if (!lf_ht_init(&a->ips, 256))
        return false;
    if (!lf_ht_init(&a->users, 256)) {
        lf_ht_free(&a->ips);
        return false;
    }
    return true;
}

void lf_analyzer_free(lf_analyzer *a)
{
    lf_ht_free(&a->ips);
    lf_ht_free(&a->users);
    for (size_t i = 0; i < a->alerts_len; i++)
        free(a->alerts[i].ip);
    free(a->alerts);
    a->alerts = NULL;
    a->alerts_len = a->alerts_cap = 0;
}

static void entry_touch(lf_entry *e, const lf_event *ev)
{
    e->attempts++;
    if (ev->success)
        e->successes++;
    else
        e->failures++;
    if (!e->has_time) {
        e->first_seen = e->last_seen = ev->timestamp;
        e->has_time = true;
    } else {
        if (ev->timestamp < e->first_seen)
            e->first_seen = ev->timestamp;
        if (ev->timestamp > e->last_seen)
            e->last_seen = ev->timestamp;
    }
}

/* Push t onto the ring buffer, growing (and linearising) if full. */
static bool ring_push(lf_entry *e, int64_t t)
{
    if (e->fail_len == e->fail_cap) {
        size_t new_cap = e->fail_cap ? e->fail_cap * 2 : 16;
        int64_t *fresh = malloc(new_cap * sizeof *fresh);
        if (!fresh)
            return false;
        for (size_t i = 0; i < e->fail_len; i++)
            fresh[i] =
                e->fail_times[(e->fail_head + i) % e->fail_cap];
        free(e->fail_times);
        e->fail_times = fresh;
        e->fail_cap = new_cap;
        e->fail_head = 0;
    }
    e->fail_times[(e->fail_head + e->fail_len) % e->fail_cap] = t;
    e->fail_len++;
    return true;
}

static void ring_evict_old(lf_entry *e, int64_t cutoff)
{
    while (e->fail_len > 0 && e->fail_times[e->fail_head] < cutoff) {
        e->fail_head = (e->fail_head + 1) % e->fail_cap;
        e->fail_len--;
    }
    if (e->fail_len == 0)
        e->fail_head = 0;
}

static bool raise_alert(lf_analyzer *a, const lf_entry *ip_entry,
                        int64_t window_start, int64_t window_end,
                        long failures)
{
    if (a->alerts_len == a->alerts_cap) {
        size_t new_cap = a->alerts_cap ? a->alerts_cap * 2 : 16;
        lf_alert *fresh = realloc(a->alerts, new_cap * sizeof *fresh);
        if (!fresh)
            return false;
        a->alerts = fresh;
        a->alerts_cap = new_cap;
    }
    char *ip_copy = strdup(ip_entry->key);
    if (!ip_copy)
        return false;
    lf_alert *al = &a->alerts[a->alerts_len++];
    al->ip = ip_copy;
    al->window_start = window_start;
    al->window_end = window_end;
    al->failures = failures;

    if (a->live_alerts) {
        char start[32], end[32];
        fprintf(stderr,
                "[ALERT] brute force from %s: %ld failures between "
                "%s and %s\n",
                al->ip, al->failures,
                lf_format_ts(window_start, start, sizeof start),
                lf_format_ts(window_end, end, sizeof end));
    }
    return true;
}

bool lf_analyzer_record(lf_analyzer *a, const lf_event *ev)
{
    a->parsed++;
    if (ev->success)
        a->successes++;
    else
        a->failures++;
    if (!a->has_ts) {
        a->first_ts = a->last_ts = ev->timestamp;
        a->has_ts = true;
    } else {
        if (ev->timestamp < a->first_ts)
            a->first_ts = ev->timestamp;
        if (ev->timestamp > a->last_ts)
            a->last_ts = ev->timestamp;
    }

    lf_entry *user = lf_ht_get_or_insert(&a->users, ev->user);
    if (!user)
        return false;
    entry_touch(user, ev);

    lf_entry *ip = lf_ht_get_or_insert(&a->ips, ev->ip);
    if (!ip)
        return false;
    entry_touch(ip, ev);

    if (!ev->success) {
        ring_evict_old(ip, ev->timestamp - a->window_seconds);
        if (!ring_push(ip, ev->timestamp))
            return false;
        if ((long)ip->fail_len >= a->threshold) {
            if (!ip->alerted) {
                ip->alerted = true;
                int64_t start = ip->fail_times[ip->fail_head];
                if (!raise_alert(a, ip, start, ev->timestamp,
                                 (long)ip->fail_len))
                    return false;
            }
        } else {
            ip->alerted = false; /* burst over; next one alerts again */
        }
    }
    return true;
}

bool lf_analyzer_feed_line(lf_analyzer *a, const char *line, size_t len)
{
    a->total_lines++;
    lf_event ev;
    if (!lf_parse_line(line, len, a->syslog_year, &ev)) {
        a->malformed++;
        return true;
    }
    return lf_analyzer_record(a, &ev);
}

bool lf_analyzer_feed_stream(lf_analyzer *a, FILE *in)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    bool ok = true;
    while ((n = getline(&line, &cap, in)) >= 0) {
        if (!lf_analyzer_feed_line(a, line, (size_t)n)) {
            ok = false;
            break;
        }
    }
    if (ferror(in))
        ok = false;
    free(line);
    return ok;
}
