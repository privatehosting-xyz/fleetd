#!/bin/sh
# Downloads one fleetd release binary, checks it against a SHA-256 given on the command line, and
# hands it the rest of the install: `fleetd install`, which reads the enrollment code from
# standard input.
#
# Usage, as root:
#   sh install.sh VERSION HASH... [-- FLEETD-INSTALL-FLAGS...] < code
#
#   VERSION  the release tag, for example v0.2.0
#   HASH     the expected SHA-256 of the binary, either as OS-ARCH=HEX (for example
#            linux-amd64=3b1f...), given once per platform so one line fits every machine, or as
#            bare HEX, meaning the binary for this machine
#   FLAGS    passed to `fleetd install` unchanged, for example --mount /srv or --dry-run
#
# Nothing is made executable or run until its SHA-256 matches. The script refuses to go on if a
# tool it needs is missing, if the platform is not one fleetd supports, or if no hash is given for
# this platform. It never takes the enrollment code as an argument, where other users could see it.
#
# FLEETD_RELEASES_URL replaces the download base (default
# https://github.com/privatehosting-xyz/fleetd/releases/download). It must be https, except that the
# tests use file:// and http://127.0.0.1. The binary is checked against HASH either way.
set -eu
umask 077

die() {
	printf 'install.sh: %s\n' "$*" >&2
	exit 1
}

usage() {
	printf '%s\n' 'usage: sh install.sh VERSION HASH... [-- FLEETD-INSTALL-FLAGS...] < code' >&2
	exit 2
}

[ "$#" -ge 2 ] || usage
version=$1
shift
printf '%s\n' "$version" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?' ||
	die "version '$version' is not a release tag like v0.2.0"

# Which binary this machine needs.
os=$(uname -s) || die "uname failed"
arch=$(uname -m) || die "uname failed"
case $os in
Linux) os=linux ;;
Darwin) os=darwin ;;
*) die "unsupported operating system '$os': fleetd runs on Linux and macOS" ;;
esac
case $arch in
x86_64 | amd64) arch=amd64 ;;
aarch64 | arm64) arch=arm64 ;;
*) die "unsupported architecture '$arch': fleetd runs on amd64 and arm64" ;;
esac
platform=$os-$arch

# Pick this platform's hash from the arguments before --; what follows -- goes to fleetd install.
want=
bare=
while [ "$#" -gt 0 ]; do
	arg=$1
	shift
	if [ "$arg" = "--" ]; then
		break
	fi
	case $arg in
	*=*)
		p=${arg%%=*}
		h=${arg#*=}
		;;
	*)
		[ -z "$bare" ] || die "more than one bare hash given"
		bare=1
		p=$platform
		h=$arg
		;;
	esac
	printf '%s\n' "$h" | grep -Eqx '[0-9a-fA-F]{64}' || die "'$arg' is not a SHA-256 in hex"
	case $p in
	linux-amd64 | linux-arm64 | darwin-amd64 | darwin-arm64) ;;
	*) die "'$p' is not a platform fleetd is released for" ;;
	esac
	if [ "$p" = "$platform" ]; then
		[ -z "$want" ] || die "more than one hash given for $platform"
		want=$(printf '%s' "$h" | tr 'A-F' 'a-f')
	fi
done
[ -n "$want" ] || die "no hash given for this machine ($platform)"

# fleetd install needs root unless it only prints its plan; say so before downloading anything.
dry_run=
for arg in "$@"; do
	if [ "$arg" = "--dry-run" ]; then
		dry_run=1
	fi
done
if [ -z "$dry_run" ] && [ "$(id -u)" != 0 ]; then
	die "run this as root (for example with sudo), or pass -- --dry-run to see the plan"
fi

if command -v sha256sum > /dev/null 2>&1; then
	sum() { sha256sum "$1"; }
elif command -v shasum > /dev/null 2>&1; then
	sum() { shasum -a 256 "$1"; }
else
	die "neither sha256sum nor shasum is installed, so the download cannot be checked"
fi

base=${FLEETD_RELEASES_URL:-https://github.com/privatehosting-xyz/fleetd/releases/download}
case $base in
https://*) proto='=https' ;;
file://*) proto='=file' ;;
http://127.0.0.1:* | http://127.0.0.1/*) proto='=http' ;;
*) die "the download base '$base' is not https" ;;
esac
url=$base/$version/fleetd-$platform

# A directory only this user can use, in sticky /tmp so no one else can move it, removed on exit.
tmp=
trap 'if [ -n "$tmp" ]; then rm -rf "$tmp"; fi' EXIT
trap 'exit 1' HUP INT TERM
tmp=$(mktemp -d /tmp/fleetd-install.XXXXXX) || die "mktemp failed"
bin=$tmp/fleetd

printf 'install.sh: downloading %s\n' "$url" >&2
if command -v curl > /dev/null 2>&1; then
	curl --fail --silent --show-error --location --proto "$proto" --proto-redir "$proto" \
		--max-redirs 5 --max-filesize 200000000 --output "$bin" "$url" ||
		die "downloading $url failed"
elif command -v wget > /dev/null 2>&1; then
	[ "$proto" = '=https' ] || die "wget is used only for https downloads"
	wget --quiet --https-only --max-redirect=5 --output-document="$bin" "$url" ||
		die "downloading $url failed"
else
	die "neither curl nor wget is installed"
fi
[ -f "$bin" ] || die "downloading $url gave no file"

got=$(sum "$bin") || die "computing the SHA-256 of the download failed"
got=${got%% *}
if [ "$got" != "$want" ]; then
	die "SHA-256 mismatch for fleetd-$platform $version: expected $want, got $got; nothing was installed"
fi
printf 'install.sh: SHA-256 %s matches\n' "$got" >&2

chmod 0700 "$bin"
# fleetd install copies the binary to its fixed path, so the temporary copy can go afterwards.
status=0
"$bin" install "$@" || status=$?
exit "$status"
