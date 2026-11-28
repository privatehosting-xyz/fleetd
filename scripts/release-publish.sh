#!/bin/sh
# Publishes the files release-build.sh made as the release build-<first 12 digits of COMMIT>, from
# the release workflow. The release is created as a draft, given all its files, then published;
# after that it is never changed, which is what immutable releases require.
#
# Usage: scripts/release-publish.sh REPO COMMIT DIR
#   REPO    owner/name on GitHub
#   COMMIT  the full commit hash that was built
#   DIR     holds dist/ from release-build.sh and goversion.txt (the output of go env GOVERSION)
#
# It needs gh and jq, with gh authenticated through GH_TOKEN with contents: write.
#
# It fails closed. Only a definite "not found" from GitHub counts as absent; any other error stops
# it. It refuses to publish if immutable releases are off. A build that is already published is
# checked and left alone: the run succeeds only if the release is immutable, its tag points at
# COMMIT and its files are exactly these files. A new release is checked the same way once it is
# published. Latest is GitHub's latest-release flag: it is set only on the release of the current
# tip of master, and checked again at the end so an older run never leaves itself as latest.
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
command -v gh > /dev/null 2>&1 || die "gh is not installed"
command -v jq > /dev/null 2>&1 || die "jq is not installed"
cd "$dir"
files="fleetd-darwin-amd64 fleetd-darwin-arm64 fleetd-linux-amd64 fleetd-linux-arm64 install.sh sha256sum.txt"
for f in $files; do
	[ -f "dist/$f" ] || die "dist/$f is missing"
done
[ -s goversion.txt ] || die "goversion.txt is missing"
if command -v sha256sum > /dev/null 2>&1; then
	sum() { sha256sum "$1"; }
else
	sum() { shasum -a 256 "$1"; }
fi

short=$(printf '%s' "$commit" | cut -c 1-12)
tag=build-$short
err=$(mktemp)
dl=$(mktemp -d)
trap 'rm -rf "$err" "$err.lines" "$dl"' EXIT

# api ARGS... runs gh api and prints the response. Its status is 0 on success, 4 when GitHub said
# 404 Not Found, 3 when it said 403 Forbidden, and 1 on any other failure.
api() {
	if gh api "$@" 2> "$err"; then
		return 0
	fi
	if grep -q '(HTTP 404)' "$err"; then
		return 4
	fi
	cat "$err" >&2
	if grep -q '(HTTP 403)' "$err"; then
		return 3
	fi
	return 1
}

# expected_of FILE prints the assets a release with that sha256sum.txt must have: each file with
# its SHA-256, and sha256sum.txt itself, as "sha256:HEX NAME" lines, sorted. It fails unless FILE
# lists exactly the five files, each with a SHA-256.
expected_of() {
	: > "$err.lines"
	while read -r h name; do
		case $h in
		'' | *[!0-9a-f]*) return 1 ;;
		esac
		[ "${#h}" -eq 64 ] || return 1
		printf 'sha256:%s %s\n' "$h" "${name#\*}" >> "$err.lines"
	done < "$1"
	h=$(sum "$1") || return 1
	printf 'sha256:%s sha256sum.txt\n' "${h%% *}" >> "$err.lines"
	lines=$(LC_ALL=C sort "$err.lines")
	# shellcheck disable=SC2086 # the names are a list
	[ "$(printf '%s\n' "$lines" | sed 's/^[^ ]* //' | LC_ALL=C sort)" = "$(printf '%s\n' $files | LC_ALL=C sort)" ] || return 1
	printf '%s\n' "$lines"
}
expected=$(expected_of dist/sha256sum.txt) || die "dist/sha256sum.txt does not list the five files"

# verify TAG COMMIT EXPECTED checks a published release: immutable, its tag a commit ref at
# COMMIT, and exactly the files in EXPECTED (from expected_of) with those digests. Each failure
# message ends with $after.
after=
verify() {
	v_tag=$1 v_commit=$2 v_expected=$3
	rc=0
	rel=$(api "repos/$repo/releases/tags/$v_tag") || rc=$?
	[ "$rc" -eq 0 ] || die "reading the release $v_tag failed$after"
	[ "$(printf '%s' "$rel" | jq -r '.draft')" = false ] || die "$v_tag is not published$after"
	[ "$(printf '%s' "$rel" | jq -r '.immutable')" = true ] ||
		die "$v_tag is published but not immutable; turn immutable releases on for this repository$after"
	got=$(printf '%s' "$rel" | jq -r '.assets[] | "\(.digest) \(.name)"' | LC_ALL=C sort)
	if [ "$got" != "$v_expected" ]; then
		printf 'expected:\n%s\npublished:\n%s\n' "$v_expected" "$got" >&2
		die "$v_tag is published with other files than its sha256sum.txt lists; it was left as it is$after"
	fi
	rc=0
	ref=$(api "repos/$repo/git/ref/tags/$v_tag") || rc=$?
	[ "$rc" -eq 0 ] || die "reading the tag $v_tag failed$after"
	[ "$(printf '%s' "$ref" | jq -r '.object.type + " " + .object.sha')" = "commit $v_commit" ] ||
		die "the tag $v_tag does not point at $v_commit$after"
}

# set_latest makes sure GitHub's latest release is the release of the current tip of master, if
# that commit has a published one. Otherwise latest is left to the run for the tip. The tip's
# release is checked in full first, against its own sha256sum.txt; if that fails, latest is left
# as it is and the run fails.
set_latest() {
	rc=0
	tip=$(api "repos/$repo/commits/master" --jq .sha) || rc=$?
	[ "$rc" -eq 0 ] || die "reading the tip of master failed"
	case $tip in
	'' | *[!0-9a-f]*) die "the tip of master '$tip' is not a commit hash" ;;
	esac
	[ "${#tip}" -eq 40 ] || die "the tip of master '$tip' is not a full commit hash"
	tip_tag=build-$(printf '%s' "$tip" | cut -c 1-12)
	rc=0
	tip_rel=$(api "repos/$repo/releases/tags/$tip_tag") || rc=$?
	case $rc in
	0) ;;
	4)
		echo "the tip of master ($tip_tag) has no release yet; latest is left to its run"
		return 0
		;;
	*) die "reading the release $tip_tag failed" ;;
	esac
	if [ "$(printf '%s' "$tip_rel" | jq -r '.draft')" != false ]; then
		echo "the tip of master ($tip_tag) is not published yet; latest is left to its run"
		return 0
	fi
	after="; latest was left as it is"
	if [ "$tip" = "$commit" ]; then
		tip_expected=$expected
	else
		rm -f "$dl/sha256sum.txt"
		gh release download "$tip_tag" --repo "$repo" --pattern sha256sum.txt --dir "$dl" > /dev/null ||
			die "downloading sha256sum.txt of $tip_tag failed$after"
		tip_expected=$(expected_of "$dl/sha256sum.txt") ||
			die "the sha256sum.txt of $tip_tag does not list the five files$after"
	fi
	verify "$tip_tag" "$tip" "$tip_expected"
	after=
	tip_id=$(printf '%s' "$tip_rel" | jq -r '.id')
	rc=0
	latest=$(api "repos/$repo/releases/latest" --jq .id) || rc=$?
	case $rc in
	0 | 4) ;;
	*) die "reading the latest release failed" ;;
	esac
	if [ "$latest" != "$tip_id" ]; then
		api -X PATCH "repos/$repo/releases/$tip_id" -f make_latest=true > /dev/null ||
			die "marking $tip_tag as latest failed"
		echo "marked $tip_tag as latest"
	fi
}

# Releases with this tag name, published or draft. Drafts have no tag yet, so they are found in
# the list of releases rather than by tag.
rc=0
all=$(api --paginate "repos/$repo/releases?per_page=100") || rc=$?
[ "$rc" -eq 0 ] || die "listing the releases failed"
mine=$(printf '%s' "$all" | jq -r --arg t "$tag" '.[] | select(.tag_name == $t) | "\(.id) \(.draft)"')

# Already published: check it, leave it alone.
if printf '%s\n' "$mine" | grep -q ' false$'; then
	verify "$tag" "$commit" "$expected"
	echo "$tag is already published with these files; nothing to do"
	set_latest
	exit 0
fi

# Immutable releases must be on before anything is created. Reading the setting needs admin read
# access, which the workflow token does not have; then the newest published release, which is
# immutable if the setting was on when it was published, stands in for it. With no release at all
# the check after publishing is what catches it.
rc=0
setting=$(api "repos/$repo/immutable-releases" --jq .enabled) || rc=$?
case $rc in
0) [ "$setting" = true ] || die "immutable releases are off for $repo; nothing was published" ;;
4) die "immutable releases are off for $repo; nothing was published" ;;
3)
	newest=$(printf '%s' "$all" | jq -rs 'map(.[]) | map(select(.draft == false)) | sort_by(.created_at) | last | if . == null then "none" else (.immutable // false | tostring) end')
	case $newest in
	true | none) echo "the immutable releases setting cannot be read with this token; the newest release says: $newest" ;;
	*) die "the newest release is not immutable, so immutable releases look off for $repo; nothing was published" ;;
	esac
	;;
*) die "reading the immutable releases setting failed" ;;
esac

# A tag of that name must not point at another commit.
rc=0
ref=$(api "repos/$repo/git/ref/tags/$tag") || rc=$?
case $rc in
0)
	[ "$(printf '%s' "$ref" | jq -r '.object.type + " " + .object.sha')" = "commit $commit" ] ||
		die "the tag $tag already exists and does not point at $commit; nothing was published"
	;;
4) ;;
*) die "reading the tag $tag failed" ;;
esac

# Drafts are what a run that stopped part way leaves. They were never published, so they go.
for id in $(printf '%s\n' "$mine" | sed -n 's/ true$//p'); do
	api -X DELETE "repos/$repo/releases/$id" > /dev/null || die "deleting the stale draft $id of $tag failed"
	echo "deleted the stale draft $id of $tag"
done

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
	--title "fleetd build $short" --notes-file notes.md "$@" > /dev/null ||
	die "creating the draft $tag failed; run the workflow again to replace it"

rc=0
all=$(api --paginate "repos/$repo/releases?per_page=100") || rc=$?
[ "$rc" -eq 0 ] || die "listing the releases failed"
ids=$(printf '%s' "$all" | jq -r --arg t "$tag" '.[] | select(.tag_name == $t and .draft == true) | .id')
[ "$(printf '%s\n' "$ids" | grep -c .)" -eq 1 ] || die "expected one draft of $tag, found: $ids"

# Publish it, as latest only if this commit is the tip of master now.
rc=0
tip=$(api "repos/$repo/commits/master" --jq .sha) || rc=$?
[ "$rc" -eq 0 ] || die "reading the tip of master failed"
make_latest=false
if [ "$tip" = "$commit" ]; then
	make_latest=true
fi
api -X PATCH "repos/$repo/releases/$ids" -F draft=false -f make_latest=$make_latest > /dev/null ||
	die "publishing the draft $tag failed; run the workflow again to check or replace it"

verify "$tag" "$commit" "$expected"
echo "published $tag"
set_latest
