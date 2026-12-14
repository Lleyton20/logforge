#!/bin/sh
# Benchmark: generate a 1M-line synthetic log and time analysis.
# Prints real measured numbers (3 runs) for the README.
set -eu
cd "$(dirname "$0")/.."
mkdir -p build
LOG=build/bench-1m.log
LINES=1000000

if [ ! -f "$LOG" ]; then
    echo "Generating $LINES synthetic lines -> $LOG"
    python3 tools/gen_logs.py --lines "$LINES" --seed 42 --output "$LOG"
fi
BYTES=$(wc -c < "$LOG")
echo "Log: $LOG  lines=$LINES  bytes=$BYTES"
echo "Machine: $(uname -srm)"
grep -m1 "model name" /proc/cpuinfo 2>/dev/null || true
cc --version | head -1

run=1
while [ "$run" -le 3 ]; do
    start=$(date +%s.%N)
    ./build/logforge --no-live-alerts "$LOG" > /dev/null
    end=$(date +%s.%N)
    awk -v s="$start" -v e="$end" -v lines="$LINES" -v bytes="$BYTES" \
        -v run="$run" 'BEGIN {
            t = e - s;
            printf "run %d: %.3f s  %.0f lines/sec  %.1f MiB/sec\n",
                   run, t, lines / t, (bytes / 1048576) / t;
        }'
    run=$((run + 1))
done
