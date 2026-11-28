#!/bin/sh
# Tests for scripts/install.sh, and for the hash check in the install line the README documents.
# A file:// directory stands in for the releases page and a fake fleetd records what it was
# handed, so nothing here reaches the network or needs root.
#
# Usage: scripts/install_test.sh
# The checks are strings for eval, expanded when they run.
# shellcheck disable=SC2016,SC2034
set -eu

here=$(cd "$(dirname "$0")" && pwd)
installer=$here/install.sh
readme=$here/../README.md
sh_bin=$(command -v sh)
env_bin=$(command -v env)

work=$(mktemp -d "${TMPDIR:-/tmp}/fleetd-install-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
log=$work/fleetd.log
tmplog=$work/mktemp.log
mkdir "$work/stage"

if command -v sha256sum > /dev/null 2>&1; then
	sum() { sha256sum "$1" | cut -d ' ' -f 1; }
else
	sum() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
fi

# tools DIR TOOL... makes DIR a PATH holding only the given real tools, plus fake uname and id, and
# a mktemp that logs the template it was asked for and makes the directory under $work/stage
# instead, since the tests cannot write where root would.
tools() {
	dir=$1
	shift
	mkdir -p "$dir"
	for tool in "$@"; do
		real=$(command -v "$tool") || continue
		ln -s "$real" "$dir/$tool"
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
[ "\$1" = -d ] && [ "\$#" -eq 2 ] || exit 1
d=\$('$(command -v mktemp)' -d "$work/stage/\${2##*/}") || exit 1
printf '%s %s\n' "\$2" "\$d" >> '$tmplog'
printf '%s\n' "\$d"
EOF
	chmod 0755 "$dir/uname" "$dir/id" "$dir/mktemp"
}
tools "$work/bin" grep tr rm chmod cat cut dirname curl sha256sum shasum
tools "$work/bin-nosum" grep tr rm chmod cat cut dirname curl
tools "$work/bin-nofetch" grep tr rm chmod cat cut dirname sha256sum shasum
# Fake wgets with no curl beside them: one with GNU wget's options, one like BusyBox's. Each logs
# a download it is asked for and fails it, so nothing is fetched.
for w in gnuwget oldwget; do
	tools "$work/bin-$w" grep tr rm chmod cat cut dirname sha256sum shasum
	if [ "$w" = gnuwget ]; then opts='  --no-config  --https-only'; else opts='  -O FILE  -q'; fi
	cat > "$work/bin-$w/wget" << EOF
#!/bin/sh
if [ "\$1" = --help ]; then printf 'Usage: wget [OPTION]... [URL]...\n%s\n' '$opts'; exit 0; fi
printf '%s\n' "\$*" > '$work/wget.log'
exit 4
EOF
	chmod 0755 "$work/bin-$w/wget"
done

# A fake releases page. Each binary is a script that logs its build, arguments, standard input and
# directory, then exits 0, except build 2222... whose binaries exit 3. Build 1111... is an older
# build; 3333... is the newest, and latest/ is a copy of it, as GitHub's latest pointer would be.
releases=$work/releases
old=1111111111111111111111111111111111111111
new=3333333333333333333333333333333333333333
bad=2222222222222222222222222222222222222222
fake() {
	dir=$releases/download/build-$(printf '%s' "$1" | cut -c 1-12)
	mkdir -p "$dir"
	cat > "$dir/fleetd-$2" << EOF
#!/bin/sh
printf 'build=%s\nplatform=%s\nargs=%s\nstdin=%s\ndir=%s\n' '$1' '$2' "\$*" "\$(cat)" "\$(dirname "\$0")" > '$log'
exit $3
EOF
}
for p in linux-amd64 linux-arm64 darwin-amd64 darwin-arm64; do
	fake "$old" "$p" 0
	fake "$new" "$p" 0
	fake "$bad" "$p" 3
done
mkdir -p "$releases/latest"
cp -R "$releases/download/build-333333333333" "$releases/latest/download"
h() { sum "$releases/download/build-$(printf '%s' "$1" | cut -c 1-12)/fleetd-$2"; }

fails=0
total=0
pass() {
	total=$((total + 1))
	printf 'ok   %s\n' "$1"
}
fail() {
	total=$((total + 1))
	printf 'FAIL %s\n' "$1"
	sed 's/^/     /' "$work/out" || true
	fails=$((fails + 1))
}
check() {
	name=$1
	shift
	if "$@"; then pass "$name"; else fail "$name"; fi
}

# run OS ARCH UID PATHDIR STDIN ARGS... runs the installer; its status is in $status and its output
# in $work/out.
run() {
	os=$1 arch=$2 uid=$3 pathdir=$4 stdin=$5
	shift 5
	rm -f "$log" "$tmplog"
	status=0
	printf '%s\n' "$stdin" | "$env_bin" -i PATH="$pathdir" FAKE_OS="$os" FAKE_ARCH="$arch" FAKE_UID="$uid" \
		FLEETD_RELEASES_URL="${URL-file://$releases}" "$sh_bin" "$installer" "$@" > "$work/out" 2>&1 || status=$?
}

# cleaned reports whether every directory the installer made is gone.
cleaned() {
	[ -f "$tmplog" ] || return 0
	while read -r _ d; do
		[ ! -e "$d" ] || return 1
	done < "$tmplog"
}
downloaded() { [ -f "$tmplog" ]; }
staged_in() { grep -q "^$1/fleetd-install\.XXXXXX " "$tmplog"; }
said() { grep -q -- "$1" "$work/out"; }
ran() { [ -f "$log" ]; }
logged() { grep -qx -- "$1" "$log"; }
ok_run() { [ "$status" -eq 0 ] && ran && cleaned; }
refused() { [ "$status" -ne 0 ] && said "$1" && ! ran && cleaned; }
refused_early() { [ "$status" -ne 0 ] && said "$1" && ! downloaded && ! ran; }

# The happy path: a pinned build, bare hash, dry run as a normal user, flags and the code passed
# through, staged in the user's temporary directory.
run Linux x86_64 1000 "$work/bin" fleetd1-secret "$old" "$(h "$old" linux-amd64)" -- --dry-run --mount /srv
check "verified binary is handed to fleetd install with the flags and the code on stdin" \
	eval 'ok_run && logged "build=$old" && logged "platform=linux-amd64" && logged "args=install --dry-run --mount /srv" && logged "stdin=fleetd1-secret" && said matches && staged_in /tmp'
check "the code is never printed" eval '! grep -q secret "$work/out"'

# As root the binary is staged where it can run and only root can write, not in /tmp.
run Linux x86_64 0 "$work/bin" code "$old" "$(h "$old" linux-amd64)"
check "as root on Linux the binary is staged in /usr/lib" eval 'ok_run && staged_in /usr/lib'
run Darwin arm64 0 "$work/bin" code "$old" "$(h "$old" darwin-arm64)"
check "as root on macOS the binary is staged in /private/tmp" eval 'ok_run && staged_in /private/tmp'

# One line for every platform: OS-ARCH=HEX pairs, on each platform.
all="linux-amd64=$(h "$old" linux-amd64) linux-arm64=$(h "$old" linux-arm64) darwin-amd64=$(h "$old" darwin-amd64) darwin-arm64=$(h "$old" darwin-arm64)"
for m in Linux:x86_64:linux-amd64 Linux:aarch64:linux-arm64 Linux:arm64:linux-arm64 Darwin:x86_64:darwin-amd64 Darwin:arm64:darwin-arm64; do
	os=${m%%:*} rest=${m#*:}
	arch=${rest%%:*} p=${rest#*:}
	# shellcheck disable=SC2086 # $all is a list of arguments
	run "$os" "$arch" 0 "$work/bin" code "$old" $all
	check "$os $arch picks fleetd-$p from the hash list" eval 'ok_run && logged "platform=$p" && logged "args=install"'
done

# Builds: a pinned older build is fetched from its own release even though latest is newer; a
# full commit hash and its 12-digit short form name the same release; latest works with latest's
# hashes and refuses an older build's hashes.
run Linux x86_64 0 "$work/bin" code "$old" "$(h "$old" linux-amd64)"
check "pinned older build downloads that build, not latest" eval 'ok_run && logged "build=$old" && said "download/build-111111111111/fleetd-linux-amd64"'
run Linux x86_64 0 "$work/bin" code 111111111111 "$(h "$old" linux-amd64)"
check "12-digit build id names the same release" eval 'ok_run && logged "build=$old"'
run Linux x86_64 0 "$work/bin" code latest "$(h "$new" linux-amd64)"
check "latest with latest's hash installs the newest build" eval 'ok_run && logged "build=$new" && said "latest/download/fleetd-linux-amd64"'
run Linux x86_64 0 "$work/bin" code latest "$(h "$old" linux-amd64)"
check "latest with an older build's hash refuses" refused "SHA-256 mismatch"

# Upper-case hex is the same hash.
run Darwin arm64 0 "$work/bin" code "$old" "$(h "$old" darwin-arm64 | tr 'a-f' 'A-F')"
check "upper-case hash accepted" ok_run

# The status of fleetd install is the installer's status, and the temporary copy is still removed.
run Linux x86_64 0 "$work/bin" code "$bad" "$(h "$bad" linux-amd64)"
check "fleetd install's status is passed on" eval '[ "$status" -eq 3 ] && ran && cleaned'

# Hash mismatches.
run Linux x86_64 0 "$work/bin" code "$old" "$(h "$old" linux-arm64)"
check "hash of another platform's binary refuses" refused "SHA-256 mismatch"
run Linux x86_64 0 "$work/bin" code "$old" 0000000000000000000000000000000000000000000000000000000000000000
check "wrong hash refuses" refused "nothing was installed"
run Linux x86_64 0 "$work/bin" code "$old" "linux-amd64=$(h "$old" darwin-amd64)"
check "wrong hash in a pair refuses" refused "SHA-256 mismatch"
run Linux x86_64 0 "$work/bin" code "$new" "$(h "$old" linux-amd64)"
check "another build's binary refuses" refused "SHA-256 mismatch"
check "release files untouched" eval '! [ -x "$releases/download/build-111111111111/fleetd-linux-amd64" ]'

# Unsupported platforms are refused before anything is downloaded.
for m in FreeBSD:amd64:"operating system 'FreeBSD'" Linux:i686:"architecture 'i686'" Linux:armv7l:"architecture 'armv7l'" CYGWIN_NT-10.0:x86_64:"unsupported operating system"; do
	os=${m%%:*} rest=${m#*:}
	arch=${rest%%:*} msg=${rest#*:}
	run "$os" "$arch" 0 "$work/bin" code "$old" "$(h "$old" linux-amd64)"
	check "$os $arch refused" refused_early "$msg"
done

# Bad arguments.
nl='
'
run Linux x86_64 0 "$work/bin" code "$old"
check "no hash is a usage error" refused "usage:"
run Darwin arm64 0 "$work/bin" code "$old" "linux-amd64=$(h "$old" linux-amd64)"
check "no hash for this platform refuses" refused "no hash given for this machine (darwin-arm64)"
for bh in abc123 "$(h "$old" linux-amd64 | cut -c 2-)g" "$(h "$old" linux-amd64)0" "$(h "$old" linux-amd64)${nl}junk" "junk${nl}$(h "$old" linux-amd64)" ""; do
	run Linux x86_64 0 "$work/bin" code "$old" "$bh"
	check "hash '$bh' refused" refused_early "not a SHA-256"
done
run Linux x86_64 0 "$work/bin" code "$old" "windows-amd64=$(h "$old" linux-amd64)"
check "unknown platform in a pair refuses" refused_early "not a platform"
run Linux x86_64 0 "$work/bin" code "$old" "$(h "$old" linux-amd64)" "linux-amd64=$(h "$old" linux-amd64)"
check "two hashes for one platform refuse" refused_early "more than one hash"
for b in v0.2.0 "v0.2.0${nl}../x" "${old}${nl}../x" LATEST latest/ 11111111111 11111111111111111111111111111111111111111 1111111111111111111111111111111111111ABC "../111111111111" "111111111111 " ""; do
	run Linux x86_64 0 "$work/bin" code "$b" "$(h "$old" linux-amd64)"
	check "build '$b' refused" refused_early "build '"
done

# Root is needed unless it is a dry run, and that is checked before downloading.
run Linux x86_64 1000 "$work/bin" code "$old" "$(h "$old" linux-amd64)"
check "non-root without --dry-run refused" refused_early "run this as root"

# Missing tools fail closed.
run Linux x86_64 0 "$work/bin-nosum" code "$old" "$(h "$old" linux-amd64)"
check "no sha256sum or shasum refuses" refused_early "neither sha256sum nor shasum"
run Linux x86_64 0 "$work/bin-nofetch" code "$old" "$(h "$old" linux-amd64)"
check "no curl or wget refuses" refused "neither curl nor wget"

# A build with no release.
run Linux x86_64 0 "$work/bin" code 999999999999 "$(h "$old" linux-amd64)"
check "missing release refuses" refused "downloading .* failed"

# Only https (and file:// for these tests) is accepted as the releases base.
for u in http://example.com/releases http://127.0.0.1:8080/releases ftp://example.com/x https; do
	URL=$u
	run Linux x86_64 0 "$work/bin" code "$old" "$(h "$old" linux-amd64)"
	check "releases base '$u' refused" refused_early "is not https"
	unset URL
done

# wget is used only when curl is missing, only for https, and only if it has --no-config and
# --https-only.
URL=https://example.invalid/releases
rm -f "$work/wget.log"
run Linux x86_64 0 "$work/bin-gnuwget" code "$old" "$(h "$old" linux-amd64)"
check "wget is used with --no-config and --https-only when there is no curl" \
	eval 'refused "downloading .* failed" && grep -q -- "--no-config --quiet --https-only --max-redirect=5" "$work/wget.log"'
rm -f "$work/wget.log"
run Linux x86_64 0 "$work/bin-oldwget" code "$old" "$(h "$old" linux-amd64)"
check "a wget without those options is refused before it downloads" eval 'refused "this wget lacks" && [ ! -f "$work/wget.log" ]'
unset URL
run Linux x86_64 0 "$work/bin-gnuwget" code "$old" "$(h "$old" linux-amd64)"
check "wget is not used for a file:// base" refused "wget is used only for https"

# The README's install line checks install.sh with sha256sum if there is one, else shasum -a 256,
# by comparing the computed hash with the one in the line (sha256sum -c is not used: some versions
# pass a check file with no well-formed line). The check must appear in the README exactly as
# tested here, and pass or fail the same with either tool.
readme_check='{ if command -v sha256sum >/dev/null 2>&1; then h=$(sha256sum "$d/install.sh"); else h=$(shasum -a 256 "$d/install.sh"); fi; [ "${h%% *}" = INSTALL_SH_SHA256 ]; }'
check "the README's install line uses the tested check" grep -qF -- "$readme_check" "$readme"
mkdir "$work/line"
good=$(sum "$installer")
for t in sha256sum shasum; do
	command -v "$t" > /dev/null 2>&1 || {
		printf 'skip README check with %s: not installed\n' "$t"
		continue
	}
	tools "$work/only-$t" "$t"
	for kind in good wrong placeholder tampered missing; do
		rm -f "$work/line/install.sh"
		cp "$installer" "$work/line/install.sh"
		want=$good
		case $kind in
		wrong) want=0000000000000000000000000000000000000000000000000000000000000000 ;;
		placeholder) want=INSTALL_SH_SHA256 ;;
		tampered) printf 'echo evil\n' >> "$work/line/install.sh" ;;
		missing) rm "$work/line/install.sh" ;;
		esac
		printf 'd=$1\n%s\n' "$readme_check" | sed "s/INSTALL_SH_SHA256/$want/" > "$work/readme-check.sh"
		st=0
		"$env_bin" -i PATH="$work/only-$t" "$sh_bin" "$work/readme-check.sh" "$work/line" > "$work/out" 2>&1 || st=$?
		if [ "$kind" = good ]; then
			check "README check with only $t passes a matching install.sh" [ "$st" -eq 0 ]
		else
			check "README check with only $t refuses a $kind install.sh" [ "$st" -ne 0 ]
		fi
	done
done

if [ "$fails" -ne 0 ]; then
	printf '%d of %d install.sh tests failed\n' "$fails" "$total"
	exit 1
fi
printf 'all %d install.sh tests passed\n' "$total"
