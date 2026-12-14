#include "logforge.h"

#include <stdlib.h>
#include <string.h>

/* logforge [options] [logfile ...]
 * Streams auth/syslog files (or stdin) and reports top talkers and
 * sliding-window brute-force alerts. Exit 0 on success (alerts are
 * findings, not errors), 1 on I/O or allocation failure, 2 on bad
 * usage. Live alerts go to stderr so --json stdout stays valid JSON.
 */

static void usage(FILE *out)
{
    fprintf(out,
        "Usage: logforge [options] [logfile ...]\n"
        "  --json                 emit JSON instead of the text report\n"
        "  --threshold N          failures in window that raise an "
        "alert (default 10)\n"
        "  --window-minutes M     sliding-window width in minutes "
        "(default 5)\n"
        "  --window-seconds S     sliding-window width in seconds\n"
        "  --top N                rows per top-talkers table "
        "(default 10)\n"
        "  --year YYYY            year assumed for syslog timestamps "
        "(default %d)\n"
        "  --no-live-alerts       do not print alerts to stderr as "
        "they fire\n"
        "  --help                 show this help\n"
        "  --version              show version\n"
        "With no files (or \"-\"), reads stdin.\n",
        LF_DEFAULT_YEAR);
}

static bool parse_long_arg(const char *s, long *out)
{
    if (!s || !*s)
        return false;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (!end || *end != '\0')
        return false;
    *out = v;
    return true;
}

int main(int argc, char **argv)
{
    long threshold = 10;
    int64_t window_seconds = 5 * 60;
    long top = 10;
    long year = LF_DEFAULT_YEAR;
    bool json = false;
    bool live_alerts = true;

    /* First pass: options; collect file arguments in place. */
    int files_start = argc;
    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        long v;
        if (strcmp(arg, "--json") == 0) {
            json = true;
        } else if (strcmp(arg, "--no-live-alerts") == 0) {
            live_alerts = false;
        } else if (strcmp(arg, "--help") == 0) {
            usage(stdout);
            return 0;
        } else if (strcmp(arg, "--version") == 0) {
            printf("logforge 1.0.0\n");
            return 0;
        } else if (strcmp(arg, "--threshold") == 0) {
            if (++i >= argc || !parse_long_arg(argv[i], &v) || v < 1) {
                fprintf(stderr, "logforge: --threshold needs N >= 1\n");
                return 2;
            }
            threshold = v;
        } else if (strcmp(arg, "--window-minutes") == 0) {
            if (++i >= argc || !parse_long_arg(argv[i], &v) || v < 0) {
                fprintf(stderr,
                        "logforge: --window-minutes needs M >= 0\n");
                return 2;
            }
            window_seconds = (int64_t)v * 60;
        } else if (strcmp(arg, "--window-seconds") == 0) {
            if (++i >= argc || !parse_long_arg(argv[i], &v) || v < 0) {
                fprintf(stderr,
                        "logforge: --window-seconds needs S >= 0\n");
                return 2;
            }
            window_seconds = (int64_t)v;
        } else if (strcmp(arg, "--top") == 0) {
            if (++i >= argc || !parse_long_arg(argv[i], &v) || v < 0) {
                fprintf(stderr, "logforge: --top needs N >= 0\n");
                return 2;
            }
            top = v;
        } else if (strcmp(arg, "--year") == 0) {
            if (++i >= argc || !parse_long_arg(argv[i], &v) || v < 1970 ||
                v > 2100) {
                fprintf(stderr,
                        "logforge: --year needs YYYY in 1970..2100\n");
                return 2;
            }
            year = v;
        } else if (arg[0] == '-' && arg[1] != '\0') {
            fprintf(stderr, "logforge: unknown option %s\n", arg);
            usage(stderr);
            return 2;
        } else {
            files_start = i;
            break;
        }
    }

    lf_analyzer a;
    if (!lf_analyzer_init(&a, threshold, window_seconds, (int)year)) {
        fprintf(stderr, "logforge: out of memory\n");
        return 1;
    }
    a.live_alerts = live_alerts;

    bool ok = true;
    if (files_start >= argc) {
        ok = lf_analyzer_feed_stream(&a, stdin);
        if (!ok)
            fprintf(stderr, "logforge: error reading stdin\n");
    } else {
        for (int i = files_start; i < argc && ok; i++) {
            if (strcmp(argv[i], "-") == 0) {
                ok = lf_analyzer_feed_stream(&a, stdin);
                if (!ok)
                    fprintf(stderr, "logforge: error reading stdin\n");
                continue;
            }
            FILE *in = fopen(argv[i], "r");
            if (!in) {
                fprintf(stderr, "logforge: cannot open %s\n", argv[i]);
                ok = false;
                break;
            }
            ok = lf_analyzer_feed_stream(&a, in);
            if (!ok)
                fprintf(stderr, "logforge: error reading %s\n", argv[i]);
            fclose(in);
        }
    }

    if (ok) {
        if (json)
            lf_report_json(stdout, &a, (size_t)top);
        else
            lf_report_human(stdout, &a, (size_t)top);
    }
    lf_analyzer_free(&a);
    return ok ? 0 : 1;
}
