#!/usr/bin/env python3
"""Generate SYNTHETIC auth logs for LogForge demos and benchmarks.

All data produced here is fake: hostnames, users, and timestamps are
invented, and every IP comes from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which are reserved
for examples and never routed. The mix is roughly 70% accepted
logins, 29% scattered failures, a planted brute-force burst every
~2000 lines, and ~0.5% malformed lines.
"""

import argparse
import random
import sys
from datetime import datetime, timedelta

NORMAL_USERS = ["lleyton", "deploy", "alice", "bob", "carol", "dave",
                "erin", "frank", "grace", "heidi"]
TARGET_USERS = ["root", "admin", "ubuntu", "postgres", "oracle",
                "test", "user", "pi"]
HOSTS = ["web1", "web2", "db1", "bastion"]
MALFORMED = [
    "not a log line at all",
    "Dec 14 02:15:01 web1 cron[1]: (root) CMD (/usr/bin/true)",
    "Dec 14 02:15:01 web1 sshd[1]: Connection closed by 203.0.113.1",
    "",
    "#### corrupted ####",
]


def fmt(ts, host, pid, msg):
    return f"{ts:%b %d %H:%M:%S} {host} sshd[{pid}]: {msg}"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lines", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--output", default="-", help="path, or - for stdout")
    args = ap.parse_args()
    if args.lines < 0:
        ap.error("--lines must be >= 0")

    rng = random.Random(args.seed)
    out = sys.stdout if args.output == "-" else open(args.output, "w")
    ts = datetime(2026, 12, 14, 0, 0, 0)
    written = 0
    chunk = []

    def emit(line):
        nonlocal written
        chunk.append(line)
        written += 1
        if len(chunk) >= 10000:
            out.write("\n".join(chunk) + "\n")
            chunk.clear()

    try:
        while written < args.lines:
            # Plant a brute-force burst roughly every 2000 lines.
            if written > 0 and written % 2000 == 0:
                attacker = f"203.0.113.{rng.randint(1, 254)}"
                target = rng.choice(TARGET_USERS)
                host = rng.choice(HOSTS)
                for _ in range(min(rng.randint(15, 30),
                                   args.lines - written)):
                    ts += timedelta(seconds=rng.randint(1, 6))
                    invalid = "invalid user " if rng.random() < 0.5 else ""
                    emit(fmt(ts, host, rng.randint(1000, 9999),
                             f"Failed password for {invalid}{target} "
                             f"from {attacker} "
                             f"port {rng.randint(1024, 65535)} ssh2"))
                continue

            ts += timedelta(seconds=rng.randint(0, 3))
            host = rng.choice(HOSTS)
            pid = rng.randint(1000, 9999)
            roll = rng.random()
            if roll < 0.005:
                emit(rng.choice(MALFORMED))
            elif roll < 0.705:
                user = rng.choice(NORMAL_USERS)
                ip = f"192.0.2.{rng.randint(1, 254)}"
                method = rng.choice(["password", "publickey"])
                emit(fmt(ts, host, pid,
                         f"Accepted {method} for {user} from {ip} "
                         f"port {rng.randint(1024, 65535)} ssh2"))
            else:
                user = rng.choice(TARGET_USERS + NORMAL_USERS)
                ip = (f"198.51.100.{rng.randint(1, 254)}"
                      if rng.random() < 0.7
                      else f"203.0.113.{rng.randint(1, 254)}")
                invalid = "invalid user " if rng.random() < 0.4 else ""
                emit(fmt(ts, host, pid,
                         f"Failed password for {invalid}{user} "
                         f"from {ip} port {rng.randint(1024, 65535)} ssh2"))
        if chunk:
            out.write("\n".join(chunk) + "\n")
    finally:
        if out is not sys.stdout:
            out.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
