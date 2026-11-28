#!/bin/sh
# Builds one static fleetd binary per supported target into dist/.
# Usage: scripts/build.sh [VERSION]
set -eu
cd "$(dirname "$0")/.."
version=${1:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}
mkdir -p dist
for target in linux/amd64 linux/arm64 darwin/arm64 darwin/amd64; do
	goos=${target%/*}
	goarch=${target#*/}
	out=dist/fleetd-$goos-$goarch
	CGO_ENABLED=0 GOOS=$goos GOARCH=$goarch go build -mod=vendor -trimpath \
		-ldflags "-s -w -X main.version=$version" -o "$out" ./cmd/fleetd
	echo "$out"
done
(cd dist && shasum -a 256 fleetd-* > SHA256SUMS)
