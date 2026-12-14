#include "logforge.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

/* Parser for sshd-style auth lines, e.g.
 *   Dec 14 02:15:01 web1 sshd[1234]: Failed password for invalid user
 *       admin from 203.0.113.10 port 51234 ssh2
 *   Dec 14 02:15:02 web1 sshd[1234]: Accepted publickey for lleyton
 *       from 192.0.2.10 port 51235 ssh2
 *   2026-12-14T02:15:03 web1 sshd[1234]: Failed password for root
 *       from 198.51.100.5 port 22 ssh2
 * PAM style is also recognised:
 *   Dec 14 02:15:04 web1 sshd[1234]: pam_unix(sshd:auth):
 *       authentication failure; ... user=root rhost=203.0.113.10
 *
 * Anything else returns false and is counted as malformed by the
 * caller. The parser never allocates and never reads past `len`.
 */

/* --- civil date <-> epoch seconds (Howard Hinnant's algorithms) --- */

static int64_t days_from_civil(int64_t y, unsigned m, unsigned d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static void civil_from_days(int64_t z, int64_t *y, unsigned *m, unsigned *d)
{
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t yy = (int64_t)yoe + era * 400;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp + (mp < 10 ? 3 : -9);
    *y = yy + (*m <= 2);
}

char *lf_format_ts(int64_t ts, char *buf, size_t cap)
{
    int64_t days = ts / 86400;
    int64_t secs = ts % 86400;
    if (secs < 0) {
        secs += 86400;
        days -= 1;
    }
    int64_t y;
    unsigned m, d;
    civil_from_days(days, &y, &m, &d);
    snprintf(buf, cap, "%04lld-%02u-%02u %02lld:%02lld:%02lld",
             (long long)y, m, d, (long long)(secs / 3600),
             (long long)((secs % 3600) / 60), (long long)(secs % 60));
    return buf;
}

/* --- small scanning helpers (all bounded by `end`) --- */

static const char *skip_spaces(const char *p, const char *end)
{
    while (p < end && (*p == ' ' || *p == '\t'))
        p++;
    return p;
}

/* Parse a non-negative integer of at most 10 digits. */
static bool parse_uint(const char **pp, const char *end, long *out)
{
    const char *p = *pp;
    if (p >= end || !isdigit((unsigned char)*p))
        return false;
    long v = 0;
    int digits = 0;
    while (p < end && isdigit((unsigned char)*p)) {
        if (++digits > 10)
            return false;
        v = v * 10 + (*p - '0');
        p++;
    }
    *out = v;
    *pp = p;
    return true;
}

static bool parse_hms(const char **pp, const char *end, long *secs_out)
{
    long h, m, s;
    const char *p = *pp;
    if (!parse_uint(&p, end, &h) || p >= end || *p++ != ':')
        return false;
    if (!parse_uint(&p, end, &m) || p >= end || *p++ != ':')
        return false;
    if (!parse_uint(&p, end, &s))
        return false;
    if (h > 23 || m > 59 || s > 60)
        return false;
    *secs_out = h * 3600 + m * 60 + s;
    *pp = p;
    return true;
}

/* Copy the next whitespace-delimited token into dst (truncating if
 * needed). Returns pointer past the token, or NULL if there is none. */
static const char *copy_token(const char *p, const char *end, char *dst,
                              size_t cap)
{
    p = skip_spaces(p, end);
    if (p >= end)
        return NULL;
    size_t n = 0;
    while (p < end && *p != ' ' && *p != '\t') {
        if (n + 1 < cap)
            dst[n++] = *p;
        p++;
    }
    dst[n] = '\0';
    return n > 0 ? p : NULL;
}

/* Find needle in [p, end). Returns pointer to it or NULL. */
static const char *find_sub(const char *p, const char *end,
                            const char *needle)
{
    size_t nlen = strlen(needle);
    if ((size_t)(end - p) < nlen)
        return NULL;
    for (const char *q = p; q + nlen <= end; q++) {
        if (memcmp(q, needle, nlen) == 0)
            return q;
    }
    return NULL;
}

static bool valid_ip_token(const char *s)
{
    size_t n = strlen(s);
    if (n < 3 || n >= LF_MAX_IP)
        return false;
    bool has_dot_or_colon = false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '.' || c == ':')
            has_dot_or_colon = true;
        else if (!isxdigit((unsigned char)c))
            return false;
    }
    return has_dot_or_colon;
}

static const char *const MONTHS[] = {"Jan", "Feb", "Mar", "Apr",
                                     "May", "Jun", "Jul", "Aug",
                                     "Sep", "Oct", "Nov", "Dec"};

/* Parse the leading timestamp. On success *pp points just past it. */
static bool parse_timestamp(const char **pp, const char *end,
                            int syslog_year, int64_t *ts_out)
{
    const char *p = skip_spaces(*pp, end);

    /* ISO form: YYYY-MM-DD[T ]HH:MM:SS[.fff][Z|+HH:MM] */
    if (end - p >= 19 && isdigit((unsigned char)p[0]) && p[4] == '-' &&
        p[7] == '-') {
        long year, mon, day, secs;
        const char *q = p;
        if (!parse_uint(&q, end, &year) || q >= end || *q++ != '-')
            return false;
        if (!parse_uint(&q, end, &mon) || q >= end || *q++ != '-')
            return false;
        if (!parse_uint(&q, end, &day))
            return false;
        if (q >= end || (*q != 'T' && *q != ' '))
            return false;
        q++;
        if (!parse_hms(&q, end, &secs))
            return false;
        if (mon < 1 || mon > 12 || day < 1 || day > 31)
            return false;
        /* Skip fractional seconds / timezone up to the next space. */
        while (q < end && *q != ' ' && *q != '\t')
            q++;
        *ts_out = days_from_civil(year, (unsigned)mon, (unsigned)day) *
                      86400 +
                  secs;
        *pp = q;
        return true;
    }

    /* Syslog form: "Dec 14 02:15:01" (day may be space-padded). */
    if (end - p < 15)
        return false;
    int month = 0;
    for (int i = 0; i < 12; i++) {
        if (memcmp(p, MONTHS[i], 3) == 0) {
            month = i + 1;
            break;
        }
    }
    if (month == 0)
        return false;
    const char *q = skip_spaces(p + 3, end);
    long day, secs;
    if (!parse_uint(&q, end, &day) || day < 1 || day > 31)
        return false;
    q = skip_spaces(q, end);
    if (!parse_hms(&q, end, &secs))
        return false;
    *ts_out = days_from_civil(syslog_year, (unsigned)month,
                              (unsigned)day) *
                  86400 +
              secs;
    *pp = q;
    return true;
}

bool lf_parse_line(const char *line, size_t len, int syslog_year,
                   lf_event *out)
{
    if (!line || !out || len == 0)
        return false;

    /* Reject binary garbage up front: embedded NULs and control bytes
     * (other than tab) mean this is not a text log line. After this
     * check the buffer is safe to scan as text within [line, end). */
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)line[i];
        if ((c < 0x20 && c != '\t' && c != '\n' && c != '\r') ||
            c == 0x7f)
            return false;
    }

    const char *p = line;
    const char *end = line + len;
    while (end > p && (end[-1] == '\n' || end[-1] == '\r'))
        end--;
    if (end == p)
        return false;

    memset(out, 0, sizeof *out);
    if (!parse_timestamp(&p, end, syslog_year, &out->timestamp))
        return false;

    /* Host token. */
    p = copy_token(p, end, out->host, sizeof out->host);
    if (!p)
        return false;

    /* Service token up to ':'; strip a trailing "[pid]". */
    p = skip_spaces(p, end);
    const char *colon = find_sub(p, end, ":");
    if (!colon || colon == p)
        return false;
    size_t svc_len = (size_t)(colon - p);
    const char *bracket = find_sub(p, colon, "[");
    if (bracket)
        svc_len = (size_t)(bracket - p);
    if (svc_len == 0)
        return false;
    if (svc_len >= sizeof out->service)
        svc_len = sizeof out->service - 1;
    memcpy(out->service, p, svc_len);
    out->service[svc_len] = '\0';

    const char *msg = skip_spaces(colon + 1, end);
    if (msg >= end)
        return false;

    /* Outcome. */
    if (find_sub(msg, end, "Accepted ") || find_sub(msg, end, "accepted "))
        out->success = true;
    else if (find_sub(msg, end, "Failed ") ||
             find_sub(msg, end, "failed ") ||
             find_sub(msg, end, "authentication failure") ||
             find_sub(msg, end, "Invalid user "))
        out->success = false;
    else
        return false; /* not an auth outcome we understand */

    /* User: "for invalid user X", "for X", "Invalid user X", "user=X". */
    const char *u = find_sub(msg, end, "for invalid user ");
    if (u) {
        if (!copy_token(u + strlen("for invalid user "), end, out->user,
                        sizeof out->user))
            return false;
    } else if ((u = find_sub(msg, end, "Invalid user ")) != NULL) {
        if (!copy_token(u + strlen("Invalid user "), end, out->user,
                        sizeof out->user))
            return false;
    } else if ((u = find_sub(msg, end, " for ")) != NULL) {
        if (!copy_token(u + strlen(" for "), end, out->user,
                        sizeof out->user))
            return false;
    } else if ((u = find_sub(msg, end, " user=")) != NULL) {
        /* Leading space avoids matching PAM's "ruser=" field. */
        const char *q = u + strlen(" user=");
        size_t n = 0;
        while (q < end && *q != ' ' && *q != '\t' && *q != ';') {
            if (n + 1 < sizeof out->user)
                out->user[n++] = *q;
            q++;
        }
        out->user[n] = '\0';
        if (n == 0)
            return false;
    } else {
        return false;
    }
    if (out->user[0] == '\0')
        return false;

    /* Source IP: "from X" or PAM's "rhost=X". */
    const char *ip = find_sub(msg, end, " from ");
    if (ip) {
        if (!copy_token(ip + strlen(" from "), end, out->ip,
                        sizeof out->ip))
            return false;
    } else if ((ip = find_sub(msg, end, "rhost=")) != NULL) {
        const char *q = ip + strlen("rhost=");
        size_t n = 0;
        while (q < end && *q != ' ' && *q != '\t' && *q != ';') {
            if (n + 1 < sizeof out->ip)
                out->ip[n++] = *q;
            q++;
        }
        out->ip[n] = '\0';
        if (n == 0)
            return false;
    } else {
        return false;
    }
    if (!valid_ip_token(out->ip))
        return false;

    return true;
}
