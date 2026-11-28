#!/bin/sh
# Publishes the files release-build.sh made as the release build-<first 12 digits of COMMIT>, from
# the release workflow. The release is created as a draft, given all its files, then published;
# after that it is never changed, which is what immutable releases require. If the build is
# already published with the same files, it does nothing; with other files, it fails and leaves
# the release alone. The release is marked latest only if COMMIT is still the tip of master.
#
# Usage: scripts/release-publish.sh REPO COMMIT DIR
#   REPO    owner/name on GitHub
#   COMMIT  the full commit hash that was built
#   DIR     holds dist/ from release-build.sh and goversion.txt (the output of go env GOVERSION)
#
# It needs gh, authenticated through GH_TOKEN with contents: write.
set -eu

die() {
	printf 'release-publish: %s\n' "$*" >&2
	exit 1
}

[ "$#" -eq 3 ] || die "usage: scripts/release-publish.sh REPO COMMIT DIR"
repo=$1 commit=$2 dir=$3
case $repo in
*/*/* | *[!A-Za-z0-9._/-]*) die "'$repo' is not owner/name" ;;
?*/?*) ;;
*) die "'$repo' is not owner/name" ;;
esac
case $commit in
'' | *[!0-9a-f]*) die "'$commit' is not a commit hash" ;;
esac
[ "${#commit}" -eq 40 ] || die "'$commit' is not a full commit hash"
cd "$dir"
files="fleetd-darwin-amd64 fleetd-darwin-arm64 fleetd-linux-amd64 fleetd-linux-arm64 install.sh sha256sum.txt"
for f in $files; do
	[ -f "dist/$f" ] || die "dist/$f is missing"
done
[ -s goversion.txt ] || die "goversion.txt is missing"

short=$(printf '%s' "$commit" | cut -c 1-12)
tag=build-$short

# Already published: only check it holds what this run built.
state=$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft 2> /dev/null) || state=none
if [ "$state" = false ]; then
	rm -f published-sha256sum.txt
	gh release download "$tag" --repo "$repo" --pattern sha256sum.txt --output published-sha256sum.txt ||
		die "$tag is published but its sha256sum.txt could not be read"
	if cmp -s published-sha256sum.txt dist/sha256sum.txt; then
		echo "$tag is already published with these files; nothing to do"
		exit 0
	fi
	diff published-sha256sum.txt dist/sha256sum.txt >&2 || true
	die "$tag is already published with other files; it was left as it is"
fi
# A draft is what a run that stopped part way leaves. It was never published, so it is replaced.
if [ "$state" = true ]; then
	gh release delete "$tag" --repo "$repo" --yes || die "deleting the stale draft $tag failed"
fi
# A tag of that name must not point at another commit.
if tagged=$(gh api "repos/$repo/git/ref/tags/$tag" --jq .object.sha 2> /dev/null); then
	[ "$tagged" = "$commit" ] || die "tag $tag already points at $tagged"
fi

{
	echo "fleetd built from commit $commit with $(cat goversion.txt) by scripts/release-build.sh."
	echo "The Linux and macOS runners built identical files. See the README to verify and reproduce them."
	echo
	echo '```'
	cat dist/sha256sum.txt
	echo '```'
} > notes.md
set --
for f in $files; do
	set -- "$@" "dist/$f"
done
gh release create "$tag" --repo "$repo" --draft --target "$commit" \
	--title "fleetd build $short" --notes-file notes.md "$@" ||
	die "creating the draft $tag failed; run the workflow again to replace it"

tip=$(gh api "repos/$repo/commits/master" --jq .sha) || die "reading the tip of master failed"
latest=--latest=false
if [ "$tip" = "$commit" ]; then
	latest=--latest
fi
gh release edit "$tag" --repo "$repo" --draft=false "$latest" ||
	die "publishing the draft $tag failed; run the workflow again to replace it"
echo "published $tag ($latest)"
