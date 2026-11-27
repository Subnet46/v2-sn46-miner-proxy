#!/bin/sh
# Runs one fuzz target for N seconds: ./fuzz/run.sh <target> <seconds> [max_len]   (from crates/sn46-wire)
# Log: fuzz/logs/<target>.log. At most three of these at a time: other jobs share the machine.
set -eu
target="$1"; seconds="$2"; max_len="${3:-4096}"
mkdir -p fuzz/logs
exec cargo +nightly fuzz run "$target" -- -max_total_time="$seconds" -dict=fuzz/dict/wire.dict \
    -max_len="$max_len" -timeout=30 -rss_limit_mb=4096 -print_final_stats=1 > "fuzz/logs/$target.log" 2>&1
