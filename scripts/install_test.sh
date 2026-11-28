#!/bin/sh
# Tests for scripts/install.sh. A file:// directory stands in for the releases page and a fake
# fleetd records what it was handed, so nothing here reaches the network or needs root.
#
# Usage: scripts/install_test.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
installer=$here/install.sh
sh_bin=$(command -v sh)
env_bin=$(command -v env)

work=$(mktemp -d "${TMPDIR:-/tmp}/fleetd-install-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
log=$work/fleetd.log
tmplog=$work/mktemp.log

if command -v sha256sum > /dev/null 2>&1; then
	sum() { sha256sum "$1" | cut -d ' ' -f 1; }
else
	sum() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
fi

# tools DIR TOOL... makes DIR a PATH holding only the given real tools, plus fake uname, id and
# mktemp (which records every directory it makes).
tools() {
	dir=$1
	shift
	mkdir -p "$dir"
	for t in "$@"; do
		real=$(command -v "$t") || continue
		ln -s "$real" "$dir/$t"
	done
	cat > "$dir/uname" << 'EOF'
#!/bin/sh
case $1 in
-s) printf '%s\n' "$FAKE_OS" ;;
-m) printf '%s\n' "$FAKE_ARCH" ;;
esac
EOF
	cat > "$dir/id" << 'EOF'
#!/bin/sh
printf '%s\n' "$FAKE_UID"
EOF
	cat > "$dir/mktemp" << EOF
#!/bin/sh
d=\$('$(command -v mktemp)' "\$@") || exit 1
printf '%s\n' "\$d" >> '$tmplog'
printf '%s\n' "\$d"
EOF
	chmod 0755 "$dir/uname" "$dir/id" "$dir/mktemp"
}
tools "$work/bin" grep tr rm chmod cat dirname curl sha256sum shasum
tools "$work/bin-nosum" grep tr rm chmod cat dirname curl
tools "$work/bin-nofetch" grep tr rm chmod cat dirname sha256sum shasum

# A fake release: each binary is a script that logs its arguments, its standard input and its own
# directory, then exits with the status in its name's release (v1.2.3 exits 0, v1.2.4 exits 3).
releases=$work/releases
fake() {
	mkdir -p "$releases/$1"
	cat > "$releases/$1/fleetd-$2" << EOF
#!/bin/sh
printf 'platform=%s\nargs=%s\nstdin=%s\ndir=%s\n' '$2' "\$*" "\$(cat)" "\$(dirname "\$0")" > '$log'
exit $3
EOF
}
for p in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
	fake v1.2.3 "$p" 0
	fake v1.2.4 "$p" 3
done
h() { sum "$releases/$1/fleetd-$2"; }

fails=0
pass() { printf 'ok   %s\n' "$1"; }
fail() {
	printf 'FAIL %s\n' "$1"
	sed 's/^/     /' "$work/out" || true
	fails=$((fails + 1))
}

# run NAME OS ARCH UID PATHDIR STDIN ARGS... runs the installer; its status is in $status and its
# output in $work/out.
run() {
	name=$1 os=$2 arch=$3 uid=$4 pathdir=$5 stdin=$6
	shift 6
	rm -f "$log" "$tmplog"
	status=0
	printf '%s\n' "$stdin" | "$env_bin" -i PATH="$pathdir" FAKE_OS="$os" FAKE_ARCH="$arch" FAKE_UID="$uid" \
		FLEETD_RELEASES_URL="${URL-file://$releases}" "$sh_bin" "$installer" "$@" > "$work/out" 2>&1 || status=$?
	: "$name"
}

# cleaned reports whether every directory the installer made is gone.
cleaned() {
	[ -f "$tmplog" ] || return 0
	while IFS= read -r d; do
		[ ! -e "$d" ] || return 1
	done < "$tmplog"
}
downloaded() { [ -f "$tmplog" ]; }
said() { grep -q -- "$1" "$work/out"; }
ran() { [ -f "$log" ]; }

# expect_refused NAME MESSAGE: the installer failed, said MESSAGE, ran nothing and left nothing.
expect_refused() {
	if [ "$status" -ne 0 ] && said "$2" && ! ran && cleaned; then pass "$1"; else fail "$1"; fi
}

# The happy path: bare hash, dry run as a normal user, flags and the code passed through.
run ok-dry Linux x86_64 1000 "$work/bin" fleetd1-secret v1.2.3 "$(h v1.2.3 linux-amd64)" -- --dry-run --mount /srv
if [ "$status" -eq 0 ] && grep -qx 'platform=linux-amd64' "$log" && grep -qx 'args=install --dry-run --mount /srv' "$log" &&
	grep -qx 'stdin=fleetd1-secret' "$log" && said 'matches' && cleaned; then
	pass "verified binary is handed to fleetd install with the flags and the code on stdin"
else
	fail "verified binary is handed to fleetd install with the flags and the code on stdin"
fi
if ! grep -q secret "$work/out"; then pass "the code is never printed"; else fail "the code is never printed"; fi

# One line for every platform: OS-ARCH=HEX pairs, as root, on each platform.
all="linux-amd64=$(h v1.2.3 linux-amd64) linux-arm64=$(h v1.2.3 linux-arm64) darwin-amd64=$(h v1.2.3 darwin-amd64) darwin-arm64=$(h v1.2.3 darwin-arm64)"
for m in Linux:x86_64:linux-amd64 Linux:aarch64:linux-arm64 Linux:arm64:linux-arm64 Darwin:x86_64:darwin-amd64 Darwin:arm64:darwin-arm64; do
	os=${m%%:*} rest=${m#*:}
	arch=${rest%%:*} p=${rest#*:}
	# shellcheck disable=SC2086 # $all is a list of arguments
	run "pairs-$p" "$os" "$arch" 0 "$work/bin" code v1.2.3 $all
	if [ "$status" -eq 0 ] && grep -qx "platform=$p" "$log" && grep -qx 'args=install' "$log" && cleaned; then
		pass "$os $arch picks fleetd-$p from the hash list"
	else
		fail "$os $arch picks fleetd-$p from the hash list"
	fi
done

# Upper-case hex is the same hash.
run upper Darwin arm64 0 "$work/bin" code v1.2.3 "$(h v1.2.3 darwin-arm64 | tr 'a-f' 'A-F')"
if [ "$status" -eq 0 ] && ran; then pass "upper-case hash accepted"; else fail "upper-case hash accepted"; fi

# The status of fleetd install is the installer's status, and the temporary copy is still removed.
run status Linux x86_64 0 "$work/bin" code v1.2.4 "$(h v1.2.4 linux-amd64)"
if [ "$status" -eq 3 ] && ran && cleaned; then pass "fleetd install's status is passed on"; else fail "fleetd install's status is passed on"; fi

# Hash mismatches: a hash for another file, and one that is simply wrong.
run mismatch Linux x86_64 0 "$work/bin" code v1.2.3 "$(h v1.2.3 linux-arm64)"
expect_refused "hash of another binary refuses" "SHA-256 mismatch"
run mismatch-zero Linux x86_64 0 "$work/bin" code v1.2.3 0000000000000000000000000000000000000000000000000000000000000000
expect_refused "wrong hash refuses" "nothing was installed"
run mismatch-pair Linux x86_64 0 "$work/bin" code v1.2.3 "linux-amd64=$(h v1.2.3 darwin-amd64)"
expect_refused "wrong hash in a pair refuses" "SHA-256 mismatch"
# The binary of another release with this release's hash.
run mismatch-version Linux x86_64 0 "$work/bin" code v1.2.4 "$(h v1.2.3 linux-amd64)"
expect_refused "binary of another version refuses" "SHA-256 mismatch"
if ! [ -x "$releases/v1.2.3/fleetd-linux-amd64" ]; then pass "release files untouched"; else fail "release files untouched"; fi

# Unsupported platforms are refused before anything is downloaded.
for m in FreeBSD:amd64:"operating system 'FreeBSD'" Linux:i686:"architecture 'i686'" Linux:armv7l:"architecture 'armv7l'" CYGWIN_NT-10.0:x86_64:"unsupported operating system"; do
	os=${m%%:*} rest=${m#*:}
	arch=${rest%%:*} msg=${rest#*:}
	run unsupported "$os" "$arch" 0 "$work/bin" code v1.2.3 "$(h v1.2.3 linux-amd64)"
	if [ "$status" -ne 0 ] && said "$msg" && ! downloaded && ! ran; then pass "$os $arch refused"; else fail "$os $arch refused"; fi
done

# Bad arguments.
run usage Linux x86_64 0 "$work/bin" code v1.2.3
expect_refused "no hash is a usage error" "usage:"
run nohash Darwin arm64 0 "$work/bin" code v1.2.3 "linux-amd64=$(h v1.2.3 linux-amd64)"
expect_refused "no hash for this platform refuses" "no hash given for this machine (darwin-arm64)"
run short Linux x86_64 0 "$work/bin" code v1.2.3 abc123
expect_refused "short hash refuses" "not a SHA-256"
run nonhex Linux x86_64 0 "$work/bin" code v1.2.3 "$(h v1.2.3 linux-amd64 | cut -c 2-)g"
expect_refused "non-hex hash refuses" "not a SHA-256"
run badplat Linux x86_64 0 "$work/bin" code v1.2.3 "windows-amd64=$(h v1.2.3 linux-amd64)"
expect_refused "unknown platform in a pair refuses" "not a platform"
run dup Linux x86_64 0 "$work/bin" code v1.2.3 "$(h v1.2.3 linux-amd64)" "linux-amd64=$(h v1.2.3 linux-amd64)"
expect_refused "two hashes for one platform refuse" "more than one hash"
for v in latest v1.2 "v1.2.3;id" "v1.2.3/../../x" "../v1.2.3" "v1.2.3 "; do
	run badversion Linux x86_64 0 "$work/bin" code "$v" "$(h v1.2.3 linux-amd64)"
	if [ "$status" -ne 0 ] && said "not a release tag" && ! downloaded && ! ran; then pass "version '$v' refused"; else fail "version '$v' refused"; fi
done

# Root is needed unless it is a dry run, and that is checked before downloading.
run notroot Linux x86_64 1000 "$work/bin" code v1.2.3 "$(h v1.2.3 linux-amd64)"
if [ "$status" -ne 0 ] && said "run this as root" && ! downloaded && ! ran; then pass "non-root without --dry-run refused"; else fail "non-root without --dry-run refused"; fi

# Missing tools fail closed.
run nosum Linux x86_64 0 "$work/bin-nosum" code v1.2.3 "$(h v1.2.3 linux-amd64)"
expect_refused "no sha256sum or shasum refuses" "neither sha256sum nor shasum"
run nofetch Linux x86_64 0 "$work/bin-nofetch" code v1.2.3 "$(h v1.2.3 linux-amd64)"
expect_refused "no curl or wget refuses" "neither curl nor wget"

# A release that does not exist.
run missing Linux x86_64 0 "$work/bin" code v9.9.9 "$(h v1.2.3 linux-amd64)"
expect_refused "missing release file refuses" "downloading .* failed"

# Only https (and the test schemes) are accepted as the download base; refused before any request.
for u in http://example.com/releases ftp://example.com/x http://127.0.0.10/x "https"; do
	URL=$u
	run base Linux x86_64 0 "$work/bin" code v1.2.3 "$(h v1.2.3 linux-amd64)"
	if [ "$status" -ne 0 ] && said "is not https" && ! downloaded && ! ran; then pass "download base '$u' refused"; else fail "download base '$u' refused"; fi
	unset URL
done

if [ "$fails" -ne 0 ]; then
	printf '%d install.sh test(s) failed\n' "$fails"
	exit 1
fi
printf 'all install.sh tests passed\n'
