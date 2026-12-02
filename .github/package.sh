#!/bin/sh
# Packs one target's release tarball: .github/package.sh <target> <version> <out dir>
# Run from the repo root after `cargo build --release --locked --target <target>`; BIN_DIR
# overrides where the built binary is. Same inputs, same bytes: sorted names, fixed owner and
# times (the last commit's), gzip without a name or time.
set -eu
target=$1 version=$2 out=$3
bin_dir=${BIN_DIR:-${CARGO_TARGET_DIR:-target}/$target/release}
pkg=sn46-miner-$target
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

mkdir "$stage/$pkg"
cp "$bin_dir/sn46-miner" "$stage/$pkg/"
cp README.md images/compose.yml images/allowed_envs.txt "$stage/$pkg/"
printf '%s\n' "$version" >"$stage/$pkg/VERSION"
chmod 644 "$stage/$pkg"/*
chmod 755 "$stage/$pkg" "$stage/$pkg/sn46-miner"

mtime=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
mkdir -p "$out"
tar -C "$stage" --sort=name --mtime="@$mtime" --owner=0 --group=0 --numeric-owner -cf - "$pkg" |
	gzip -n -9 >"$out/$pkg.tar.gz"
echo "$out/$pkg.tar.gz"
