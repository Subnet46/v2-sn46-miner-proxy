#!/usr/bin/env bash
# Builds the proxy image, reproducibly (GRILL Q3), into an OCI layout and loads it into docker.
#
#   images/build.sh release|dev <out dir> [<sn46-shared source dir>]
#
# release: the 4 release-one providers, the compiled-in fleet root from SN46_FLEET_ROOT (64 hex),
#   no fake provider, the release profile. Refused if any crate builds with a `dev` feature (S12).
# dev: adds the fake provider, the simulator socket and the run-time dev root; the canary profile
#   (debug assertions on), so a dev build is never mistaken for a release one.
#
# How: `git archive` of HEAD (and of the sn46-shared source when given: it replaces the pinned git
# dependency with a [patch] to that source, for builds before the pins name a pushed revision),
# every crates.io dependency vendored, then a build with no network in the pinned rust:alpine
# image: a static musl binary. images/oci.py writes it as a one-layer image with fixed times and
# owners, so two builds of the same commit give the same digest. Prints the manifest digest.
set -euo pipefail
kind=${1:?release|dev}; out=${2:?out dir}; shared=${3:-}
here=$(cd "$(dirname "$0")" && pwd); repo=$(cd "$here/.." && pwd)
BUILDER=rust:1.98-alpine@sha256:7cc1c22d77d9432f7fe012a70e6d3e555af54c2a6832700ed7d553f1769ae89f
URL=ssh://git@github.com/Subnet46/v2-sn46-shared.git
case $kind in
  release) features=""; profile=release; tag=sn46-proxy:$(git -C "$repo" rev-parse --short HEAD) ;;
  dev) features="--features dev"; profile=canary; tag=sn46-proxy:$(git -C "$repo" rev-parse --short HEAD)-dev ;;
  *) echo "kind: release or dev" >&2; exit 2 ;;
esac
if [ "$kind" = release ] && ! [[ "${SN46_FLEET_ROOT:-}" =~ ^[0-9a-f]{64}$ ]]; then
  echo "release: SN46_FLEET_ROOT must be the fleet root public key, 64 lower-case hex" >&2; exit 2
fi
rm -rf "$out"; mkdir -p "$out/ctx/src" "$out/target"
git -C "$repo" archive HEAD | tar -x -C "$out/ctx/src"
mkdir -p "$out/ctx/src/.cargo"
if [ -n "$shared" ]; then
  mkdir -p "$out/ctx/sn46-shared"
  git -C "$shared" archive HEAD | tar -x -C "$out/ctx/sn46-shared"
  { echo "[patch.\"$URL\"]"
    for c in sn46-types sn46-log sn46-hop; do echo "$c = { path = \"../sn46-shared/crates/$c\" }"; done
  } >> "$out/ctx/src/.cargo/config.toml"
  # The lock names the pinned git revision; the patch makes those three crates path sources, so
  # only their `source` lines go (refused below under --locked otherwise). Nothing else may change.
  cp "$out/ctx/src/Cargo.lock" "$out/lock.pinned"
  # On the host, with the network (as `cargo vendor` below): a fresh cache may lack the pins.
  (cd "$out/ctx/src" && cargo update -q -p sn46-types -p sn46-log -p sn46-hop)
  changed=$(diff "$out/lock.pinned" "$out/ctx/src/Cargo.lock" || true)
  if grep -v '^< source = "git+' <<< "$changed" | grep -q '^[<>]'
  then echo "the shared source changes the lock beyond its source lines" >&2; exit 1; fi
fi
# Every dependency in the build context; the build itself has no network.
(cd "$out/ctx/src" && cargo vendor --locked --versioned-dirs ../vendor) >> "$out/ctx/src/.cargo/config.toml"
# S12: a published image never has `dev` anywhere in its features.
(cd "$out/ctx/src" && cargo tree --locked --offline -e normal -f '{p} [{f}]' -p sn46-proxy $features) \
  > "$out/features.txt"
if [ "$kind" = release ] && grep -qE '\[([^]]*,)?dev(,[^]]*)?\]' "$out/features.txt"; then
  echo "release: a crate is built with the dev feature (S12)" >&2; exit 1
fi
docker run --rm --network none -u "$(id -u):$(id -g)" \
  -e CARGO_HOME=/tmp/cargo -e CARGO_INCREMENTAL=0 -e SOURCE_DATE_EPOCH=0 \
  -e SN46_FLEET_ROOT="${SN46_FLEET_ROOT:-}" \
  -e RUSTFLAGS="--remap-path-prefix=/build=/src -C target-feature=+crt-static -C codegen-units=1" \
  -v "$out/ctx:/build:ro" -v "$out/target:/target" -w /build/src "$BUILDER" \
  cargo build --locked --offline --profile "$profile" -p sn46-proxy --bin sn46-proxy $features \
  --target x86_64-unknown-linux-musl --target-dir /target > "$out/build.log" 2>&1 \
  || { tail -30 "$out/build.log" >&2; exit 1; }
bin="$out/target/x86_64-unknown-linux-musl/$profile/sn46-proxy"
python3 -I "$here/oci.py" "$bin" "$out/image" "$tag" > "$out/digest"
(cd "$out/image" && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -cf ../image.tar .)
docker load -q -i "$out/image.tar" > /dev/null
sha256sum "$bin" | cut -d' ' -f1 > "$out/binary.sha256"
cat "$out/digest"
