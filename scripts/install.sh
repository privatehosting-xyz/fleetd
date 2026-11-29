#!/bin/sh
# Downloads one fleetd release binary, checks it against a SHA-256 given on the command line, and
# hands it the rest of the install: `fleetd install`, which reads the enrollment code from
# standard input.
#
# Usage, as root:
#   sh install.sh BUILD HASH... [-- FLEETD-INSTALL-FLAGS...] < code
#
#   BUILD    the build to install: its commit hash (12 to 40 lower-case hex digits; the release is
#            build-<first 12>), or `latest` for the newest release
#   HASH     the expected SHA-256 of the binary, either as OS-ARCH=HEX (for example
#            linux-amd64=3b1f...), given once per platform so one line fits every machine, or as
#            bare HEX, meaning the binary for this machine
#   FLAGS    passed to `fleetd install` unchanged, for example --mount /srv or --dry-run
#
# The hashes are what is trusted, for `latest` as for a named build: nothing is made executable or
# run until its SHA-256 matches. The script refuses to go on if a tool it needs is missing, if the
# platform is not one fleetd supports, or if no hash is given for this platform. It never takes the
# enrollment code as an argument, where other users could see it.
#
# To upgrade a machine that is already enrolled, Linux or macOS, give no code: `< /dev/null`.
# fleetd install then keeps the machine key, the enrollment and the policy, replaces the binary and
# the unit or plist, and moves a state directory an older install left to its daemon user over to
# root. --mount and
# --service cannot be given to an upgrade.
#
# FLEETD_RELEASES_URL replaces the releases base (default
# https://github.com/privatehosting-xyz/fleetd/releases). It must be https; the tests use file://.
set -eu
umask 077

die() {
	printf 'install.sh: %s\n' "$*" >&2
	exit 1
}

usage() {
	printf '%s\n' 'usage: sh install.sh BUILD HASH... [-- FLEETD-INSTALL-FLAGS...] < code' >&2
	exit 2
}

[ "$#" -ge 2 ] || usage
build=$1
shift
# Checked character by character with case, so a newline or anything else outside the set fails.
case $build in
latest) ;;
'' | *[!0-9a-f]*) die "build '$build' is not a commit hash or 'latest'" ;;
*)
	[ "${#build}" -ge 12 ] && [ "${#build}" -le 40 ] ||
		die "build '$build' is not 12 to 40 hex digits"
	;;
esac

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
	case $h in
	'' | *[!0-9a-fA-F]*) die "'$arg' is not a SHA-256 in hex" ;;
	esac
	[ "${#h}" -eq 64 ] || die "'$arg' is not a SHA-256 in hex"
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
uid=$(id -u) || die "id failed"
if [ -z "$dry_run" ] && [ "$uid" != 0 ]; then
	die "run this as root (for example with sudo), or pass -- --dry-run to see the plan"
fi

if command -v sha256sum > /dev/null 2>&1; then
	sum() { sha256sum "$1"; }
elif command -v shasum > /dev/null 2>&1; then
	sum() { shasum -a 256 "$1"; }
else
	die "neither sha256sum nor shasum is installed, so the download cannot be checked"
fi

base=${FLEETD_RELEASES_URL:-https://github.com/privatehosting-xyz/fleetd/releases}
case $base in
https://*) proto='=https' ;;
file://*) proto='=file' ;;
*) die "the releases base '$base' is not https" ;;
esac
if [ "$build" = latest ]; then
	url=$base/latest/download/fleetd-$platform
else
	short=$(printf '%s' "$build" | cut -c 1-12)
	url=$base/download/build-$short/fleetd-$platform
fi

# A new directory only this user can use, removed on exit. As root it is made where programs may
# run (/tmp may be mounted noexec) and where only root can write, so no one can move it: next to
# the installed binary's directory on Linux, in sticky /private/tmp on macOS. Otherwise (a dry
# run) it is the user's own temporary directory.
if [ "$uid" = 0 ]; then
	case $os in
	linux) parent=/usr/lib ;;
	darwin) parent=/private/tmp ;;
	esac
else
	parent=${TMPDIR:-/tmp}
fi
tmp=
trap 'if [ -n "$tmp" ]; then rm -rf "$tmp"; fi' EXIT
trap 'exit 1' HUP INT TERM
tmp=$(mktemp -d "${parent%/}/fleetd-install.XXXXXX") || die "making a directory in $parent failed"
bin=$tmp/fleetd

printf 'install.sh: downloading %s\n' "$url" >&2
# curl is preferred: it keeps redirects to https too. wget's --https-only does not cover redirects;
# the hash check below is what makes either safe.
if command -v curl > /dev/null 2>&1; then
	curl -q --fail --silent --show-error --location --proto "$proto" --proto-redir "$proto" \
		--max-redirs 5 --max-filesize 200000000 --output "$bin" "$url" ||
		die "downloading $url failed"
elif command -v wget > /dev/null 2>&1; then
	[ "$proto" = '=https' ] || die "wget is used only for https downloads"
	# BusyBox wget and GNU wget before 1.17 lack these options; never run wget without them.
	help=$(wget --help 2>&1) || true
	case $help in
	*--https-only*--no-config* | *--no-config*--https-only*) ;;
	*) die "this wget lacks --https-only or --no-config (BusyBox, or GNU wget before 1.17); install curl" ;;
	esac
	wget --no-config --quiet --https-only --max-redirect=5 --output-document="$bin" "$url" ||
		die "downloading $url failed"
else
	die "neither curl nor wget is installed"
fi
[ -f "$bin" ] || die "downloading $url gave no file"

got=$(sum "$bin") || die "computing the SHA-256 of the download failed"
got=${got%% *}
if [ "$got" != "$want" ]; then
	die "SHA-256 mismatch for fleetd-$platform of build $build: expected $want, got $got; nothing was installed"
fi
printf 'install.sh: SHA-256 %s matches\n' "$got" >&2

chmod 0700 "$bin"
# fleetd install copies the binary to its fixed path, so the temporary copy can go afterwards.
status=0
"$bin" install "$@" || status=$?
exit "$status"
