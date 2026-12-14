#include "logforge.h"

#include <stdlib.h>
#include <string.h>

/* Hand-rolled assert harness: no external test framework.
 * Each CHECK is counted; failures print file:line and the process
 * exits non-zero at the end if any failed. */

static int checks = 0;
static int failures = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        checks++;                                                       \
        if (!(cond)) {                                                  \
            failures++;                                                 \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,     \
                    #cond);                                             \
        }                                                               \
    } while (0)

#define CHECK_STR(a, b) CHECK(strcmp((a), (b)) == 0)

/* ---------------- hash table ---------------- */

static void test_ht_basic(void)
{
    lf_ht ht;
    CHECK(lf_ht_init(&ht, 16));
    CHECK(ht.len == 0);
    CHECK(lf_ht_lookup(&ht, "192.0.2.1") == NULL);

    lf_entry *e = lf_ht_get_or_insert(&ht, "192.0.2.1");
    CHECK(e != NULL);
    CHECK(e->attempts == 0 && e->failures == 0);
    e->attempts = 5;

    /* Same key returns the same entry, no duplicate. */
    lf_entry *again = lf_ht_get_or_insert(&ht, "192.0.2.1");
    CHECK(again == e);
    CHECK(again->attempts == 5);
    CHECK(ht.len == 1);

    lf_entry *other = lf_ht_get_or_insert(&ht, "192.0.2.2");
    CHECK(other != NULL && other != e);
    CHECK(ht.len == 2);
    CHECK(lf_ht_lookup(&ht, "192.0.2.2") == other);
    CHECK(lf_ht_lookup(&ht, "192.0.2.3") == NULL);
    /* Prefix keys must not match. */
    CHECK(lf_ht_lookup(&ht, "192.0.2.") == NULL);
    CHECK(lf_ht_lookup(&ht, "192.0.2.10") == NULL);
    lf_ht_free(&ht);
    CHECK(ht.slots == NULL && ht.len == 0);
}

static void test_ht_resize(void)
{
    lf_ht ht;
    CHECK(lf_ht_init(&ht, 8)); /* tiny start forces many resizes */
    char key[64];
    const int n = 10000;
    for (int i = 0; i < n; i++) {
        snprintf(key, sizeof key, "10.%d.%d.%d", (i >> 16) & 255,
                 (i >> 8) & 255, i & 255);
        lf_entry *e = lf_ht_get_or_insert(&ht, key);
        CHECK(e != NULL);
        if (e)
            e->attempts = i;
    }
    CHECK(ht.len == (size_t)n);
    CHECK(ht.cap >= (size_t)n); /* grew well past the initial 8 */
    /* Load factor invariant: len / cap < 0.7 after growth policy. */
    CHECK(ht.len * 10 < ht.cap * 7 + 10);
    int found = 0;
    for (int i = 0; i < n; i++) {
        snprintf(key, sizeof key, "10.%d.%d.%d", (i >> 16) & 255,
                 (i >> 8) & 255, i & 255);
        lf_entry *e = lf_ht_lookup(&ht, key);
        if (e && e->attempts == i)
            found++;
    }
    CHECK(found == n); /* every key survived every rehash intact */
    lf_ht_free(&ht);
}

static void test_ht_collisions(void)
{
    /* Craft keys that all hash into the same initial bucket
     * (hash & 7 == 0 with cap 8) to force long probe chains. */
    lf_ht ht;
    CHECK(lf_ht_init(&ht, 8));
    char keys[64][64];
    int made = 0;
    for (int i = 0; made < 64 && i < 100000; i++) {
        char cand[64];
        snprintf(cand, sizeof cand, "collide-%d", i);
        if ((lf_hash_str(cand) & 7) == 0) {
            strcpy(keys[made], cand);
            made++;
        }
    }
    CHECK(made == 64);
    for (int i = 0; i < made; i++) {
        lf_entry *e = lf_ht_get_or_insert(&ht, keys[i]);
        CHECK(e != NULL);
        if (e)
            e->failures = i + 1;
    }
    CHECK(ht.len == (size_t)made);
    int ok = 0;
    for (int i = 0; i < made; i++) {
        lf_entry *e = lf_ht_lookup(&ht, keys[i]);
        if (e && e->failures == i + 1)
            ok++;
    }
    CHECK(ok == made);
    /* A missing key probing the same chain must terminate. */
    CHECK(lf_ht_lookup(&ht, "collide-not-present") == NULL);
    lf_ht_free(&ht);
}

static void test_ht_entry_data_survives_resize(void)
{
    /* fail_times buffers are owned by entries; resize must move the
     * pointers, not leak or double-free them (ASan verifies). */
    lf_ht ht;
    CHECK(lf_ht_init(&ht, 8));
    lf_entry *e = lf_ht_get_or_insert(&ht, "203.0.113.9");
    CHECK(e != NULL);
    e->fail_times = malloc(4 * sizeof *e->fail_times);
    CHECK(e->fail_times != NULL);
    e->fail_cap = 4;
    e->fail_len = 2;
    e->fail_times[0] = 111;
    e->fail_times[1] = 222;
    char key[64];
    for (int i = 0; i < 500; i++) {
        snprintf(key, sizeof key, "filler-%d", i);
        CHECK(lf_ht_get_or_insert(&ht, key) != NULL);
    }
    lf_entry *after = lf_ht_lookup(&ht, "203.0.113.9");
    CHECK(after != NULL);
    CHECK(after->fail_len == 2);
    CHECK(after->fail_times[0] == 111 && after->fail_times[1] == 222);
    lf_ht_free(&ht);
}

/* ---------------- parser ---------------- */

static bool parse(const char *s, lf_event *ev)
{
    return lf_parse_line(s, strlen(s), 2026, ev);
}

static void test_parser_valid(void)
{
    lf_event ev;
    CHECK(parse("Dec 14 02:15:01 web1 sshd[1234]: Failed password "
                "for invalid user admin from 203.0.113.10 port "
                "51234 ssh2",
                &ev));
    CHECK_STR(ev.host, "web1");
    CHECK_STR(ev.service, "sshd");
    CHECK_STR(ev.user, "admin");
    CHECK_STR(ev.ip, "203.0.113.10");
    CHECK(ev.success == false);

    CHECK(parse("Dec 14 02:15:02 web1 sshd[1234]: Accepted password "
                "for lleyton from 192.0.2.10 port 51235 ssh2",
                &ev));
    CHECK_STR(ev.user, "lleyton");
    CHECK(ev.success == true);

    CHECK(parse("Dec 14 02:15:03 db2 sshd[99]: Accepted publickey "
                "for deploy from 198.51.100.7 port 22 ssh2: RSA "
                "SHA256:abc",
                &ev));
    CHECK(ev.success == true);
    CHECK_STR(ev.host, "db2");

    /* Failed publickey, space-padded day, IPv6 source. */
    CHECK(parse("Jan  4 23:59:59 web1 sshd[1]: Failed publickey "
                "for root from 2001:db8::1 port 22 ssh2",
                &ev));
    CHECK_STR(ev.ip, "2001:db8::1");
    CHECK(ev.success == false);

    /* ISO timestamp. */
    lf_event iso;
    CHECK(parse("2026-12-14T02:15:01 web1 sshd[1]: Failed password "
                "for root from 203.0.113.1 port 22 ssh2",
                &iso));
    CHECK(parse("Dec 14 02:15:01 web1 sshd[1]: Failed password for "
                "root from 203.0.113.1 port 22 ssh2",
                &ev));
    CHECK(iso.timestamp == ev.timestamp);

    /* One second later really is one second later. */
    lf_event later;
    CHECK(parse("Dec 14 02:15:02 web1 sshd[1]: Failed password for "
                "root from 203.0.113.1 port 22 ssh2",
                &later));
    CHECK(later.timestamp == ev.timestamp + 1);

    /* PAM authentication failure form. */
    CHECK(parse("Dec 14 02:15:04 web1 sshd[1234]: "
                "pam_unix(sshd:auth): authentication failure; "
                "logname= uid=0 euid=0 tty=ssh ruser= "
                "rhost=203.0.113.10 user=root",
                &ev));
    CHECK_STR(ev.user, "root");
    CHECK_STR(ev.ip, "203.0.113.10");
    CHECK(ev.success == false);

    /* Invalid user without a password attempt. */
    CHECK(parse("Dec 14 02:15:05 web1 sshd[1]: Invalid user oracle "
                "from 203.0.113.11 port 40000",
                &ev));
    CHECK_STR(ev.user, "oracle");
    CHECK(ev.success == false);

    /* Trailing newline is fine. */
    CHECK(parse("Dec 14 02:15:06 web1 sshd[1]: Accepted password "
                "for a from 192.0.2.1 port 22 ssh2\n",
                &ev));
}

static void test_parser_malformed(void)
{
    lf_event ev;
    CHECK(!parse("", &ev));
    CHECK(!parse("\n", &ev));
    CHECK(!parse("   \n", &ev));
    CHECK(!parse("garbage line with no structure", &ev));
    CHECK(!parse("Dec 14 02:15:01", &ev));                 /* truncated */
    CHECK(!parse("Dec 14 02:15:01 web1", &ev));            /* no service */
    CHECK(!parse("Dec 14 02:15:01 web1 sshd[1]:", &ev));   /* no message */
    CHECK(!parse("Foo 14 02:15:01 web1 sshd[1]: Failed password "
                 "for root from 203.0.113.1 port 22 ssh2",
                 &ev));                                    /* bad month */
    CHECK(!parse("Dec 99 02:15:01 web1 sshd[1]: Failed password "
                 "for root from 203.0.113.1 port 22 ssh2",
                 &ev));                                    /* bad day */
    CHECK(!parse("Dec 14 25:15:01 web1 sshd[1]: Failed password "
                 "for root from 203.0.113.1 port 22 ssh2",
                 &ev));                                    /* bad hour */
    CHECK(!parse("Dec 14 02:15:01 web1 sshd[1]: Failed password "
                 "for root port 22 ssh2",
                 &ev));                                    /* missing IP */
    CHECK(!parse("Dec 14 02:15:01 web1 sshd[1]: Failed password "
                 "from 203.0.113.1 port 22 ssh2",
                 &ev));                                    /* missing user */
    CHECK(!parse("Dec 14 02:15:01 web1 sshd[1]: Failed password "
                 "for root from not-an-ip port 22 ssh2",
                 &ev));                                    /* bad IP */
    CHECK(!parse("Dec 14 02:15:01 web1 cron[1]: (root) CMD "
                 "(/usr/bin/true)",
                 &ev));                                    /* not auth */
    CHECK(!parse("Dec 14 02:15:01 web1 sshd[1]: Connection closed "
                 "by 203.0.113.1 port 22",
                 &ev));                                    /* no outcome */

    /* Binary bytes and embedded NULs. */
    const char bin1[] = "Dec 14 02:15:01 web1 sshd[1]: Failed "
                        "password for root from 203.0.113.1\x01\x02";
    CHECK(!lf_parse_line(bin1, sizeof bin1 - 1, 2026, &ev));
    const char bin2[] = {'D', 'e', 'c', '\0', 'x', 'y', 'z'};
    CHECK(!lf_parse_line(bin2, sizeof bin2, 2026, &ev));
    const char bin3[] = {(char)0xff, (char)0xfe, 'a', 'b', 'c'};
    CHECK(!lf_parse_line(bin3, sizeof bin3, 2026, &ev));

    /* Huge line: 1 MB of 'A', and a valid prefix with a huge tail. */
    size_t huge_len = 1024 * 1024;
    char *huge = malloc(huge_len + 1);
    CHECK(huge != NULL);
    memset(huge, 'A', huge_len);
    huge[huge_len] = '\0';
    CHECK(!lf_parse_line(huge, huge_len, 2026, &ev));
    const char *prefix = "Dec 14 02:15:01 web1 sshd[1]: Failed "
                         "password for root from 203.0.113.1 port 22 ";
    size_t plen = strlen(prefix);
    memcpy(huge, prefix, plen);
    CHECK(parse(huge, &ev)); /* huge trailing junk still parses */
    CHECK_STR(ev.ip, "203.0.113.1");
    free(huge);

    /* NULL / zero-length safety. */
    CHECK(!lf_parse_line(NULL, 0, 2026, &ev));
    CHECK(!lf_parse_line("x", 0, 2026, &ev));
}

/* ---------------- detection ---------------- */

static lf_event make_event(const char *ip, const char *user,
                           bool success, int64_t ts)
{
    lf_event ev;
    memset(&ev, 0, sizeof ev);
    ev.timestamp = ts;
    ev.success = success;
    strcpy(ev.host, "web1");
    strcpy(ev.service, "sshd");
    strcpy(ev.user, user);
    strcpy(ev.ip, ip);
    return ev;
}

static void feed_fail(lf_analyzer *a, const char *ip, int64_t ts)
{
    lf_event ev = make_event(ip, "root", false, ts);
    CHECK(lf_analyzer_record(a, &ev));
}

static void test_detection_boundary(void)
{
    /* Threshold 3 within 300s, window inclusive [t-300, t]. */
    lf_analyzer a;
    CHECK(lf_analyzer_init(&a, 3, 300, 2026));
    feed_fail(&a, "203.0.113.1", 1000);
    feed_fail(&a, "203.0.113.1", 1150);
    CHECK(a.alerts_len == 0);
    feed_fail(&a, "203.0.113.1", 1299); /* span 299s */
    CHECK(a.alerts_len == 1);
    CHECK(a.alerts[0].failures == 3);
    CHECK(a.alerts[0].window_start == 1000);
    CHECK(a.alerts[0].window_end == 1299);
    CHECK_STR(a.alerts[0].ip, "203.0.113.1");
    lf_analyzer_free(&a);

    /* Exactly at the window edge still counts (inclusive). */
    CHECK(lf_analyzer_init(&a, 3, 300, 2026));
    feed_fail(&a, "203.0.113.1", 1000);
    feed_fail(&a, "203.0.113.1", 1150);
    feed_fail(&a, "203.0.113.1", 1300); /* span exactly 300s */
    CHECK(a.alerts_len == 1);
    lf_analyzer_free(&a);

    /* One second past the edge: oldest failure evicted, no alert. */
    CHECK(lf_analyzer_init(&a, 3, 300, 2026));
    feed_fail(&a, "203.0.113.1", 1000);
    feed_fail(&a, "203.0.113.1", 1150);
    feed_fail(&a, "203.0.113.1", 1301); /* span 301s */
    CHECK(a.alerts_len == 0);
    feed_fail(&a, "203.0.113.1", 1302); /* now 1150,1301,1302 in window */
    CHECK(a.alerts_len == 1);
    lf_analyzer_free(&a);
}

static void test_detection_bursts(void)
{
    lf_analyzer a;
    CHECK(lf_analyzer_init(&a, 3, 300, 2026));
    /* One long burst = exactly one alert, not one per failure. */
    for (int i = 0; i < 20; i++)
        feed_fail(&a, "203.0.113.2", 1000 + i * 10);
    CHECK(a.alerts_len == 1);
    /* Window drains; a later burst alerts again. */
    feed_fail(&a, "203.0.113.2", 5000);
    feed_fail(&a, "203.0.113.2", 5010);
    CHECK(a.alerts_len == 1);
    feed_fail(&a, "203.0.113.2", 5020);
    CHECK(a.alerts_len == 2);
    lf_analyzer_free(&a);

    /* Per-IP isolation and successes never count toward the window. */
    CHECK(lf_analyzer_init(&a, 3, 300, 2026));
    feed_fail(&a, "203.0.113.3", 1000);
    feed_fail(&a, "203.0.113.4", 1001);
    feed_fail(&a, "203.0.113.3", 1002);
    feed_fail(&a, "203.0.113.4", 1003);
    lf_event ok = make_event("203.0.113.3", "root", true, 1004);
    CHECK(lf_analyzer_record(&a, &ok));
    CHECK(a.alerts_len == 0);
    feed_fail(&a, "203.0.113.4", 1005);
    CHECK(a.alerts_len == 1);
    CHECK_STR(a.alerts[0].ip, "203.0.113.4");
    lf_analyzer_free(&a);

    /* Threshold 1 alerts on the first failure. */
    CHECK(lf_analyzer_init(&a, 1, 300, 2026));
    feed_fail(&a, "203.0.113.5", 1000);
    CHECK(a.alerts_len == 1);
    lf_analyzer_free(&a);
}

static void test_analyzer_counters(void)
{
    lf_analyzer a;
    CHECK(lf_analyzer_init(&a, 10, 300, 2026));
    const char *lines[] = {
        "Dec 14 02:00:00 web1 sshd[1]: Failed password for root "
        "from 203.0.113.1 port 22 ssh2",
        "Dec 14 02:00:10 web1 sshd[1]: Failed password for root "
        "from 203.0.113.1 port 22 ssh2",
        "Dec 14 02:00:20 web1 sshd[1]: Accepted password for "
        "lleyton from 192.0.2.1 port 22 ssh2",
        "not a log line",
        "",
        "Dec 14 02:00:30 web1 sshd[1]: Failed password for admin "
        "from 203.0.113.1 port 22 ssh2",
    };
    for (size_t i = 0; i < sizeof lines / sizeof *lines; i++)
        CHECK(lf_analyzer_feed_line(&a, lines[i], strlen(lines[i])));
    CHECK(a.total_lines == 6);
    CHECK(a.parsed == 4);
    CHECK(a.malformed == 2);
    CHECK(a.failures == 3);
    CHECK(a.successes == 1);
    CHECK(a.ips.len == 2);
    CHECK(a.users.len == 3);
    lf_entry *ip = lf_ht_lookup(&a.ips, "203.0.113.1");
    CHECK(ip != NULL);
    CHECK(ip->attempts == 3 && ip->failures == 3 && ip->successes == 0);
    CHECK(ip->last_seen - ip->first_seen == 30);
    lf_entry *root = lf_ht_lookup(&a.users, "root");
    CHECK(root != NULL && root->failures == 2);
    lf_analyzer_free(&a);
}

/* ---------------- JSON escaping ---------------- */

static void test_json_escape(void)
{
    char buf[128];
    CHECK(lf_json_escape_buf(buf, sizeof buf, "plain") == 5);
    CHECK_STR(buf, "plain");
    lf_json_escape_buf(buf, sizeof buf, "say \"hi\"");
    CHECK_STR(buf, "say \\\"hi\\\"");
    lf_json_escape_buf(buf, sizeof buf, "back\\slash");
    CHECK_STR(buf, "back\\\\slash");
    lf_json_escape_buf(buf, sizeof buf, "a\nb\tc\rd");
    CHECK_STR(buf, "a\\nb\\tc\\rd");
    lf_json_escape_buf(buf, sizeof buf, "x\x01y\x1f");
    CHECK_STR(buf, "x\\u0001y\\u001f");
    /* UTF-8 bytes pass through unchanged. */
    lf_json_escape_buf(buf, sizeof buf, "caf\xc3\xa9");
    CHECK_STR(buf, "caf\xc3\xa9");
    /* Truncation: reports full needed length, stays NUL-terminated. */
    char small[4];
    size_t need = lf_json_escape_buf(small, sizeof small, "a\"bcdef");
    CHECK(need == 8);
    CHECK(strlen(small) < sizeof small);
    CHECK(lf_json_escape_buf(NULL, 0, "abc") == 3);
}

/* ---------------- timestamp formatting ---------------- */

static void test_format_ts(void)
{
    char buf[32];
    lf_event ev;
    CHECK(parse("Dec 14 02:15:01 web1 sshd[1]: Failed password for "
                "root from 203.0.113.1 port 22 ssh2",
                &ev));
    lf_format_ts(ev.timestamp, buf, sizeof buf);
    CHECK_STR(buf, "2026-12-14 02:15:01");
    CHECK(parse("Jan  1 00:00:00 web1 sshd[1]: Failed password for "
                "root from 203.0.113.1 port 22 ssh2",
                &ev));
    lf_format_ts(ev.timestamp, buf, sizeof buf);
    CHECK_STR(buf, "2026-01-01 00:00:00");
    /* Leap day round-trip via ISO. */
    CHECK(parse("2028-02-29T12:00:00 web1 sshd[1]: Failed password "
                "for root from 203.0.113.1 port 22 ssh2",
                &ev));
    lf_format_ts(ev.timestamp, buf, sizeof buf);
    CHECK_STR(buf, "2028-02-29 12:00:00");
}

int main(void)
{
    test_ht_basic();
    test_ht_resize();
    test_ht_collisions();
    test_ht_entry_data_survives_resize();
    test_parser_valid();
    test_parser_malformed();
    test_detection_boundary();
    test_detection_bursts();
    test_analyzer_counters();
    test_json_escape();
    test_format_ts();

    printf("%d checks, %d failures\n", checks, failures);
    if (failures == 0)
        printf("all tests passed\n");
    return failures == 0 ? 0 : 1;
}
