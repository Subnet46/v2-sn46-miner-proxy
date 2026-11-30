#!/usr/bin/env bash
# The release image checks (P4): two builds of one commit have the same digest; the release binary
# has no fake provider and never reads SN46_FAKE_URL; no crate was built with `dev` (S12);
# allowed_envs matches the provider table (checked by `cargo test -p sn46-proxy --test images`).
#
#   images/check-release.sh <build out A> <build out B>
set -euo pipefail
a=${1:?first build}; b=${2:?second build}
bin="$a/target/x86_64-unknown-linux-musl/release/sn46-proxy"
fail=0
if [ "$(cat "$a/digest")" = "$(cat "$b/digest")" ]; then echo "ok   same digest $(cat "$a/digest")"
else echo "FAIL digests differ: $(cat "$a/digest") $(cat "$b/digest")"; fail=1; fi
if [ "$(cat "$a/binary.sha256")" = "$(cat "$b/binary.sha256")" ]; then echo "ok   same binary"
else echo "FAIL binaries differ"; fail=1; fi
if grep -a -q -e SN46_FAKE_URL -e fake.invalid -e sn46-fake "$bin"; then
  echo "FAIL the release binary names the fake provider"; fail=1
else echo "ok   no fake provider in the release binary"; fi
if grep -qE '\[([^]]*,)?dev(,[^]]*)?\]' "$a/features.txt"; then echo "FAIL a crate built with dev"; fail=1
else echo "ok   no dev feature in any crate"; fi
exit $fail
