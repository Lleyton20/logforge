#!/bin/sh
# One-command demo: generate a synthetic auth log (fake data, RFC 5737
# documentation IPs, planted brute-force bursts) and analyze it.
set -eu
cd "$(dirname "$0")"
mkdir -p build
python3 tools/gen_logs.py --lines 5000 --seed 42 \
    --output build/demo.log
echo "Generated build/demo.log (5000 synthetic lines, seed 42)"
echo "Running: ./build/logforge build/demo.log"
echo
./build/logforge build/demo.log
