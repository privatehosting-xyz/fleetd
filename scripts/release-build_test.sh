#!/bin/sh
# Tests for scripts/release-build.sh: the same commit builds to the same files from two different
# directories, with separate build caches, even when the environment and the user's go env file
# try to change the build; and a tree with changes, an untracked file or an argument is refused.
# It clones the current commit, so commit your changes before running it.
#
# Usage: scripts/release-build_test.sh
# The checks are strings for eval, expanded when they run.
# shellcheck disable=SC2016,SC2034
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/fleetd-release-test.XXXXXX")
trap 'chmod -R u+w "$work" 2> /dev/null; rm -rf "$work"' EXIT

fails=0
total=0
check() {
	name=$1
	shift
	total=$((total + 1))
	if "$@"; then
		printf 'ok   %s\n' "$name"
	else
		printf 'FAIL %s\n' "$name"
		sed 's/^/     /' "$work/out" 2> /dev/null || true
		fails=$((fails + 1))
	fi
}

commit=$(git -C "$here" rev-parse HEAD)
git clone -q --no-hardlinks "$here" "$work/a"
git clone -q --no-hardlinks "$here" "$work/deeper/path/b"
git -C "$work/a" checkout -q "$commit"
git -C "$work/deeper/path/b" checkout -q "$commit"

# A plain build.
GOCACHE=$work/cache-a "$work/a/scripts/release-build.sh" > "$work/out" 2>&1
check "build in the first clone" [ -s "$work/a/dist/sha256sum.txt" ]

# A hostile build: a go env file and environment variables that would each change the output if
# they were honoured.
mkdir -p "$work/goenv"
cat > "$work/goenv/env" << 'EOF'
GOFLAGS=-ldflags=-X=main.commit=evil
GOAMD64=v3
GOARM64=v9.0
CGO_ENABLED=1
GOEXPERIMENT=nosynchashtriemap
GOFIPS140=latest
GOTOOLCHAIN=auto
EOF
status=0
GOENV=$work/goenv/env GOCACHE=$work/cache-b GOFLAGS=-tags=evil GOAMD64=v4 GOARM64=v8.5 CGO_ENABLED=1 \
	GOEXPERIMENT=boringcrypto GOFIPS140=latest GOWORK=$work/go.work GOTOOLCHAIN=auto GOPATH=$work/gopath \
	"$work/deeper/path/b/scripts/release-build.sh" > "$work/out" 2>&1 || status=$?
check "build in the second clone with a hostile go env file and environment" [ "$status" -eq 0 ]
check "both builds give identical files" cmp "$work/a/dist/sha256sum.txt" "$work/deeper/path/b/dist/sha256sum.txt"
for f in fleetd-darwin-amd64 fleetd-darwin-arm64 fleetd-linux-amd64 fleetd-linux-arm64 install.sh; do
	check "$f is identical" cmp "$work/a/dist/$f" "$work/deeper/path/b/dist/$f"
done
check "the commit is stamped" grep -q "$commit" "$work/a/dist/fleetd-linux-amd64"
check "the hostile commit is not" eval '! grep -q "main.commit=evil" "$work/deeper/path/b/dist/fleetd-linux-amd64"'

# Refusals.
refuses() {
	status=0
	GOCACHE=$work/cache-a "$work/a/scripts/release-build.sh" "$@" > "$work/out" 2>&1 || status=$?
	[ "$status" -ne 0 ] && grep -q "$msg" "$work/out"
}
msg=usage
check "an argument is refused" refuses v1.2.3
msg="untracked files"
printf 'package main\n\nfunc init() { commit = "evil" }\n' > "$work/a/cmd/fleetd/zz_evil.go"
check "an untracked .go file is refused" refuses
rm "$work/a/cmd/fleetd/zz_evil.go"
printf '\n' >> "$work/a/README.md"
check "a changed tracked file is refused" refuses
git -C "$work/a" checkout -q -- README.md
printf 'x\n' > "$work/a/vendor/zz_evil.txt"
check "an untracked file under vendor is refused" refuses
rm "$work/a/vendor/zz_evil.txt"
msg=needs
printf '1.0.0\n' > "$work/a/.go-version"
check "a Go version other than .go-version is refused" refuses
git -C "$work/a" checkout -q -- .go-version

if [ "$fails" -ne 0 ]; then
	printf '%d of %d release-build tests failed\n' "$fails" "$total"
	exit 1
fi
printf 'all %d release-build tests passed\n' "$total"
