#!/bin/sh
# Builds the release files for the checked-out commit, reproducibly, into dist/:
#   dist/fleetd-<os>-<arch>  one static binary per supported target
#   dist/install.sh          a copy of scripts/install.sh
#   dist/sha256sum.txt       the SHA-256 of each of those files, in sha256sum format
#
# Usage: scripts/release-build.sh
#
# fleetd has no version numbers: a build is named by its commit. The same commit built with the Go
# version in .go-version gives byte-identical files on any machine: cgo is off, paths are trimmed,
# no VCS information or build ID is embedded, Go's own configuration file is ignored, every build
# setting that changes the output is fixed below, and the only stamped value is the commit hash.
# The build refuses a tree with any change or untracked file, because the commit it stamps would
# not be what was built.
set -eu

die() {
	printf 'release-build: %s\n' "$*" >&2
	exit 1
}

[ "$#" -eq 0 ] || die "usage: scripts/release-build.sh (it builds the checked-out commit)"

cd "$(dirname "$0")/.."

# Settings that change the output, fixed before go runs at all. GOENV=off makes go ignore the
# user's go env file (go env -w), which an empty variable alone would not override.
GOENV=off
GOWORK=off
GOTOOLCHAIN=local
CGO_ENABLED=0
GOFLAGS=
GOAMD64=v1
GOARM64=v8.0
GOEXPERIMENT=
GOFIPS140=off
export GOENV GOWORK GOTOOLCHAIN CGO_ENABLED GOFLAGS GOAMD64 GOARM64 GOEXPERIMENT GOFIPS140

command -v go > /dev/null 2>&1 || die "go is not installed"
want_go=go$(tr -d ' \n' < .go-version)
have_go=$(go env GOVERSION) || die "go env failed (see above)"
[ "$have_go" = "$want_go" ] || die "this build needs $want_go (from .go-version), not $have_go"

if [ -n "$(git status --porcelain)" ]; then
	git status --short >&2
	die "the work tree has changes or untracked files; commit, stash or remove them first"
fi
commit=$(git rev-parse --verify 'HEAD^{commit}') || die "not a git checkout"

rm -rf dist
mkdir dist
for target in linux/amd64 linux/arm64 darwin/arm64 darwin/amd64; do
	goos=${target%/*}
	goarch=${target#*/}
	out=dist/fleetd-$goos-$goarch
	GOOS=$goos GOARCH=$goarch go build -mod=vendor -trimpath -buildvcs=false \
		-ldflags "-s -w -buildid= -X main.commit=$commit" \
		-o "$out" ./cmd/fleetd
	echo "$out"
done
cp scripts/install.sh dist/install.sh
chmod 0644 dist/install.sh
echo dist/install.sh

if command -v sha256sum > /dev/null 2>&1; then
	sum() { sha256sum "$@"; }
elif command -v shasum > /dev/null 2>&1; then
	sum() { shasum -a 256 "$@"; }
else
	die "neither sha256sum nor shasum is installed"
fi
(cd dist && sum fleetd-darwin-amd64 fleetd-darwin-arm64 fleetd-linux-amd64 fleetd-linux-arm64 install.sh > sha256sum.txt)
echo dist/sha256sum.txt
