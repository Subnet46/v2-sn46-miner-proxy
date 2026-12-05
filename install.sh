#!/bin/sh
# Installs sn46-miner, the SN46 miner's CLI, from a release of Subnet46/v2-sn46-miner-proxy.
#
#   curl -fsSL https://raw.githubusercontent.com/Subnet46/v2-sn46-miner-proxy/dev/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- --system    # into /usr/local/bin, with sudo
#
# SN46_VERSION=v0.1.0 picks a release (default: the latest). SN46_BIN_DIR overrides where the
# binary goes. SN46_RELEASES points at another copy of the releases page (file:// for tests).
# Safe to run again: it replaces what changed and says what it did.
set -eu

repo=Subnet46/v2-sn46-miner-proxy
releases=${SN46_RELEASES:-https://github.com/$repo/releases}
version=${SN46_VERSION:-latest}

say() { printf 'sn46: %s\n' "$*"; }
die() { printf 'sn46: error: %s\n' "$*" >&2; exit 1; }
has() { command -v "$1" >/dev/null 2>&1; }

usage() {
	cat <<'EOF'
usage: install.sh [--system]
  installs sn46-miner into ~/.local/bin (--system: /usr/local/bin, with sudo)
  SN46_VERSION=vX.Y.Z  a given release instead of the latest
  SN46_BIN_DIR=<dir>   another install directory
EOF
}

system=0
for arg; do
	case $arg in
	--system) system=1 ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown option: $arg (try --help)" ;;
	esac
done

[ "$(uname -s)" = Linux ] || die "only Linux is supported, not $(uname -s)"
case $(uname -m) in
x86_64 | amd64) target=x86_64-unknown-linux-gnu ;;
aarch64 | arm64) target=aarch64-unknown-linux-gnu ;;
*) die "no release for $(uname -m): build from source (README)" ;;
esac

sudo=
if [ "$system" = 1 ]; then
	bin_dir=${SN46_BIN_DIR:-/usr/local/bin}
	share=/usr/local/share/sn46
	if [ "$(id -u)" != 0 ]; then
		has sudo || die "--system needs root or sudo"
		sudo=sudo
	fi
else
	bin_dir=${SN46_BIN_DIR:-$HOME/.local/bin}
	share=${XDG_DATA_HOME:-$HOME/.local/share}/sn46
fi

fetch() {
	if has curl; then
		curl -fsSL --proto '=https,file' --proto-redir '=https' -o "$2" "$1"
	elif has wget; then
		wget -q -O "$2" "$1"
	else
		die "curl or wget is required"
	fi
}

sha256() {
	if has sha256sum; then
		sha256sum "$1" | cut -d ' ' -f 1
	elif has shasum; then
		shasum -a 256 "$1" | cut -d ' ' -f 1
	else
		die "sha256sum or shasum is required"
	fi
}

# put <mode> <source> <destination>: installs the file unless an identical one is there.
put() {
	if [ -f "$3" ] && cmp -s "$2" "$3"; then
		say "unchanged  $3"
		return
	fi
	$sudo mkdir -p "$(dirname "$3")"
	$sudo cp "$2" "$3.sn46-new"
	$sudo chmod "$1" "$3.sn46-new"
	$sudo mv -f "$3.sn46-new" "$3"
	say "installed  $3"
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM

if [ "$version" = latest ]; then base=$releases/latest/download; else base=$releases/download/$version; fi
pkg=sn46-miner-$target
asset=$pkg.tar.gz

say "downloading $asset ($version) from $base"
fetch "$base/$asset" "$tmp/$asset" || die "no $asset in release $version"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "no SHA256SUMS in release $version"
want=$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "$asset is not listed in SHA256SUMS"
got=$(sha256 "$tmp/$asset")
[ "$got" = "$want" ] || die "sha256 mismatch for $asset: expected $want, got $got"
say "sha256 ok  $got"

tar -xzf "$tmp/$asset" -C "$tmp"
[ -f "$tmp/$pkg/sn46-miner" ] || die "$asset does not hold sn46-miner"
installed=$(cat "$tmp/$pkg/VERSION" 2>/dev/null || echo "$version")

put 755 "$tmp/$pkg/sn46-miner" "$bin_dir/sn46-miner"
for f in compose.yml allowed_envs.txt; do
	if [ -f "$tmp/$pkg/$f" ]; then put 644 "$tmp/$pkg/$f" "$share/$f"; fi
done

say "sn46-miner $installed is in $bin_dir; the proxy's compose file is in $share"
case ":$PATH:" in
*":$bin_dir:"*) ;;
*) say "note: $bin_dir is not on PATH; add it: export PATH=\"$bin_dir:\$PATH\"" ;;
esac
say "next: deploy the proxy to Phala, then run sn46-miner register (README)"
