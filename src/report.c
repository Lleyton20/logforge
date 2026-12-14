#include "logforge.h"

#include <stdlib.h>
#include <string.h>

/* Human-readable and JSON reports. JSON is hand-rolled (zero
 * dependencies) with proper string escaping. */

/* Escape one character; returns bytes written to tmp (max 6). */
static size_t escape_char(unsigned char c, char tmp[6])
{
    switch (c) {
    case '"':  tmp[0] = '\\'; tmp[1] = '"';  return 2;
    case '\\': tmp[0] = '\\'; tmp[1] = '\\'; return 2;
    case '\b': tmp[0] = '\\'; tmp[1] = 'b';  return 2;
    case '\f': tmp[0] = '\\'; tmp[1] = 'f';  return 2;
    case '\n': tmp[0] = '\\'; tmp[1] = 'n';  return 2;
    case '\r': tmp[0] = '\\'; tmp[1] = 'r';  return 2;
    case '\t': tmp[0] = '\\'; tmp[1] = 't';  return 2;
    default:
        if (c < 0x20) {
            static const char hex[] = "0123456789abcdef";
            tmp[0] = '\\'; tmp[1] = 'u'; tmp[2] = '0'; tmp[3] = '0';
            tmp[4] = hex[c >> 4]; tmp[5] = hex[c & 0xf];
            return 6;
        }
        tmp[0] = (char)c; /* printable ASCII and UTF-8 bytes pass through */
        return 1;
    }
}

void lf_json_escape(FILE *out, const char *s)
{
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        char tmp[6];
        size_t n = escape_char(*p, tmp);
        fwrite(tmp, 1, n, out);
    }
}

size_t lf_json_escape_buf(char *dst, size_t cap, const char *src)
{
    size_t needed = 0;
    size_t written = 0;
    for (const unsigned char *p = (const unsigned char *)src; *p; p++) {
        char tmp[6];
        size_t n = escape_char(*p, tmp);
        for (size_t i = 0; i < n; i++) {
            if (cap > 0 && written + 1 < cap)
                dst[written++] = tmp[i];
            needed++;
        }
    }
    if (cap > 0)
        dst[written] = '\0';
    return needed;
}

/* --- top-talkers selection --- */

typedef const lf_entry *entry_ptr;

static int cmp_by_failures(const void *pa, const void *pb)
{
    const lf_entry *a = *(entry_ptr *)pa;
    const lf_entry *b = *(entry_ptr *)pb;
    if (a->failures != b->failures)
        return a->failures < b->failures ? 1 : -1;
    if (a->attempts != b->attempts)
        return a->attempts < b->attempts ? 1 : -1;
    return strcmp(a->key, b->key);
}

static int cmp_by_attempts(const void *pa, const void *pb)
{
    const lf_entry *a = *(entry_ptr *)pa;
    const lf_entry *b = *(entry_ptr *)pb;
    if (a->attempts != b->attempts)
        return a->attempts < b->attempts ? 1 : -1;
    if (a->failures != b->failures)
        return a->failures < b->failures ? 1 : -1;
    return strcmp(a->key, b->key);
}

/* Collect occupied entries sorted by the comparator. Caller frees.
 * Returns NULL on OOM or when the table is empty (*count set to 0). */
static entry_ptr *sorted_entries(const lf_ht *ht, size_t *count,
                                 int (*cmp)(const void *, const void *))
{
    *count = ht->len;
    if (ht->len == 0)
        return NULL;
    entry_ptr *arr = malloc(ht->len * sizeof *arr);
    if (!arr) {
        *count = 0;
        return NULL;
    }
    size_t n = 0;
    for (size_t i = 0; i < ht->cap; i++)
        if (ht->slots[i].occupied)
            arr[n++] = &ht->slots[i];
    qsort(arr, n, sizeof *arr, cmp);
    return arr;
}

/* --- human report --- */

static void human_top(FILE *out, const char *title, const lf_ht *ht,
                      size_t top_n,
                      int (*cmp)(const void *, const void *))
{
    size_t count;
    entry_ptr *arr = sorted_entries(ht, &count, cmp);
    fprintf(out, "\n%s\n", title);
    if (!arr) {
        fprintf(out, "  (none)\n");
        return;
    }
    fprintf(out, "  %-4s %-24s %9s %9s %10s  %s\n", "#", "key",
            "failures", "attempts", "successes", "last seen");
    size_t show = count < top_n ? count : top_n;
    for (size_t i = 0; i < show; i++) {
        char ts[32];
        fprintf(out, "  %-4zu %-24s %9ld %9ld %10ld  %s\n", i + 1,
                arr[i]->key, arr[i]->failures, arr[i]->attempts,
                arr[i]->successes,
                arr[i]->has_time
                    ? lf_format_ts(arr[i]->last_seen, ts, sizeof ts)
                    : "-");
    }
    free(arr);
}

void lf_report_human(FILE *out, const lf_analyzer *a, size_t top_n)
{
    fprintf(out, "LogForge report\n===============\n");
    fprintf(out, "Lines: %ld (parsed %ld, malformed %ld)\n",
            a->total_lines, a->parsed, a->malformed);
    fprintf(out, "Attempts: %ld (successes %ld, failures %ld)\n",
            a->parsed, a->successes, a->failures);
    fprintf(out, "Unique IPs: %zu   Unique users: %zu\n", a->ips.len,
            a->users.len);
    if (a->has_ts) {
        char first[32], last[32];
        fprintf(out, "Time range: %s to %s\n",
                lf_format_ts(a->first_ts, first, sizeof first),
                lf_format_ts(a->last_ts, last, sizeof last));
    }
    fprintf(out,
            "\nAlerts: %zu (threshold %ld failures within %lld seconds)\n",
            a->alerts_len, a->threshold,
            (long long)a->window_seconds);
    for (size_t i = 0; i < a->alerts_len; i++) {
        char start[32], end[32];
        fprintf(out,
                "  [ALERT] %s: %ld failures between %s and %s\n",
                a->alerts[i].ip, a->alerts[i].failures,
                lf_format_ts(a->alerts[i].window_start, start,
                             sizeof start),
                lf_format_ts(a->alerts[i].window_end, end, sizeof end));
    }
    human_top(out, "Top IPs by failures", &a->ips, top_n, cmp_by_failures);
    human_top(out, "Top IPs by attempts", &a->ips, top_n, cmp_by_attempts);
    human_top(out, "Top users by failures", &a->users, top_n,
              cmp_by_failures);
    human_top(out, "Top users by attempts", &a->users, top_n,
              cmp_by_attempts);
}

/* --- JSON report --- */

static void json_top(FILE *out, const lf_ht *ht, size_t top_n,
                     int (*cmp)(const void *, const void *))
{
    size_t count;
    entry_ptr *arr = sorted_entries(ht, &count, cmp);
    fputc('[', out);
    if (arr) {
        size_t show = count < top_n ? count : top_n;
        for (size_t i = 0; i < show; i++) {
            char first[32], last[32];
            fprintf(out, "%s{\"key\": \"", i ? ", " : "");
            lf_json_escape(out, arr[i]->key);
            fprintf(out,
                    "\", \"attempts\": %ld, \"failures\": %ld, "
                    "\"successes\": %ld, \"first_seen\": \"%s\", "
                    "\"last_seen\": \"%s\"}",
                    arr[i]->attempts, arr[i]->failures,
                    arr[i]->successes,
                    arr[i]->has_time
                        ? lf_format_ts(arr[i]->first_seen, first,
                                       sizeof first)
                        : "",
                    arr[i]->has_time
                        ? lf_format_ts(arr[i]->last_seen, last,
                                       sizeof last)
                        : "");
        }
        free(arr);
    }
    fputc(']', out);
}

void lf_report_json(FILE *out, const lf_analyzer *a, size_t top_n)
{
    char first[40], last[40];
    if (a->has_ts) {
        char tmp[32];
        snprintf(first, sizeof first, "\"%s\"",
                 lf_format_ts(a->first_ts, tmp, sizeof tmp));
        snprintf(last, sizeof last, "\"%s\"",
                 lf_format_ts(a->last_ts, tmp, sizeof tmp));
    } else {
        snprintf(first, sizeof first, "null");
        snprintf(last, sizeof last, "null");
    }
    fprintf(out, "{\n  \"summary\": {");
    fprintf(out,
            "\"total_lines\": %ld, \"parsed\": %ld, \"malformed\": %ld, "
            "\"successes\": %ld, \"failures\": %ld, \"unique_ips\": %zu, "
            "\"unique_users\": %zu, \"threshold\": %ld, "
            "\"window_seconds\": %lld, \"first_seen\": %s, "
            "\"last_seen\": %s},\n",
            a->total_lines, a->parsed, a->malformed, a->successes,
            a->failures, a->ips.len, a->users.len, a->threshold,
            (long long)a->window_seconds, first, last);

    fprintf(out, "  \"alerts\": [");
    for (size_t i = 0; i < a->alerts_len; i++) {
        char start[32], end[32];
        fprintf(out, "%s{\"ip\": \"", i ? ", " : "");
        lf_json_escape(out, a->alerts[i].ip);
        fprintf(out,
                "\", \"failures\": %ld, \"window_start\": \"%s\", "
                "\"window_end\": \"%s\"}",
                a->alerts[i].failures,
                lf_format_ts(a->alerts[i].window_start, start,
                             sizeof start),
                lf_format_ts(a->alerts[i].window_end, end, sizeof end));
    }
    fprintf(out, "],\n");

    fprintf(out, "  \"top_ips_by_failures\": ");
    json_top(out, &a->ips, top_n, cmp_by_failures);
    fprintf(out, ",\n  \"top_ips_by_attempts\": ");
    json_top(out, &a->ips, top_n, cmp_by_attempts);
    fprintf(out, ",\n  \"top_users_by_failures\": ");
    json_top(out, &a->users, top_n, cmp_by_failures);
    fprintf(out, ",\n  \"top_users_by_attempts\": ");
    json_top(out, &a->users, top_n, cmp_by_attempts);
    fprintf(out, "\n}\n");
}
