#!/bin/sh
# Tests for scripts/release-publish.sh against a fake gh that keeps its releases and tags in a
# directory, so nothing here reaches GitHub.
#
# Usage: scripts/release-publish_test.sh
# The checks are strings for eval, expanded when they run.
# shellcheck disable=SC2016,SC2034
set -eu

here=$(cd "$(dirname "$0")" && pwd)
publish=$here/release-publish.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/fleetd-publish-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
gh_state=$work/gh

commit=0123456789abcdef0123456789abcdef01234567
other=fedcba9876543210fedcba9876543210fedcba98
tag=build-0123456789ab

# A fake gh with just the calls release-publish.sh makes. A release is a directory holding its
# files and a draft marker; latest names the latest release. Every call is logged.
mkdir -p "$work/bin"
cat > "$work/bin/gh" << 'EOF'
#!/bin/sh
s=$GH_STATE
printf '%s\n' "$*" >> "$s/log"
[ ! -f "$s/fail-$1-$2" ] || exit 1
case "$1 $2" in
"release view")
	[ -d "$s/releases/$3" ] || { echo "release not found" >&2; exit 1; }
	if [ -f "$s/releases/$3/.draft" ]; then echo true; else echo false; fi
	;;
"release download")
	[ -d "$s/releases/$3" ] && [ ! -f "$s/releases/$3/.draft" ] || exit 1
	cp "$s/releases/$3/sha256sum.txt" "$9"
	;;
"release delete")
	[ -f "$s/releases/$3/.draft" ] || { echo "refusing to delete a published release" >&2; exit 1; }
	rm -rf "$s/releases/$3"
	;;
"release create")
	t=$3
	[ ! -d "$s/releases/$t" ] || { echo "release exists" >&2; exit 1; }
	shift 3
	mkdir -p "$s/releases/$t"
	while [ "$#" -gt 0 ]; do
		case $1 in
		--repo | --target | --title | --notes-file) [ "$1" != --target ] || printf '%s\n' "$2" > "$s/releases/$t/.target"; [ "$1" != --notes-file ] || cp "$2" "$s/releases/$t/.notes"; shift 2 ;;
		--draft) touch "$s/releases/$t/.draft"; shift ;;
		*) cp "$1" "$s/releases/$t/"; shift ;;
		esac
	done
	[ -f "$s/releases/$t/.draft" ] || { echo "the fake only supports drafts" >&2; exit 1; }
	;;
"release edit")
	[ -f "$s/releases/$3/.draft" ] || { echo "release $3 is immutable" >&2; exit 1; }
	rm "$s/releases/$3/.draft"
	mkdir -p "$s/tags"
	cp "$s/releases/$3/.target" "$s/tags/$3"
	case " $* " in *" --latest "*) printf '%s\n' "$3" > "$s/latest" ;; esac
	;;
"api repos/"*/git/ref/tags/*)
	t=${2##*/}
	[ -f "$s/tags/$t" ] || exit 1
	cat "$s/tags/$t"
	;;
"api repos/"*/commits/master)
	cat "$s/tip"
	;;
*)
	echo "fake gh: unexpected $*" >&2
	exit 2
	;;
esac
EOF
chmod 0755 "$work/bin/gh"

# The build to publish.
mkdir -p "$work/out/dist"
for f in fleetd-darwin-amd64 fleetd-darwin-arm64 fleetd-linux-amd64 fleetd-linux-arm64 install.sh; do
	printf '%s\n' "$f" > "$work/out/dist/$f"
done
(cd "$work/out/dist" && printf 'sums of this build\n' > sha256sum.txt)
printf 'go1.27.4\n' > "$work/out/goversion.txt"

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
		sed 's/^/     /' "$work/run.out" "$gh_state/log" 2> /dev/null || true
		fails=$((fails + 1))
	fi
}

fresh() {
	rm -rf "$gh_state"
	mkdir -p "$gh_state/releases"
	: > "$gh_state/log"
	printf '%s\n' "${1:-$commit}" > "$gh_state/tip"
}
run() {
	status=0
	PATH="$work/bin:$PATH" GH_STATE=$gh_state sh "$publish" "$@" > "$work/run.out" 2>&1 || status=$?
}
published() {
	[ -f "$gh_state/releases/$tag/sha256sum.txt" ] && [ ! -f "$gh_state/releases/$tag/.draft" ] &&
		[ "$(cat "$gh_state/tags/$tag")" = "$commit" ]
}
said() { grep -q -- "$1" "$work/run.out"; }
called() { grep -q -- "$1" "$gh_state/log"; }

# First publish: a draft with every file, then published and marked latest.
fresh
run privatehosting-xyz/fleetd "$commit" "$work/out"
check "publishes a new build as one release" eval '[ "$status" -eq 0 ] && published'
check "it was created as a draft with all files, then published" eval 'called "release create $tag --repo privatehosting-xyz/fleetd --draft --target $commit" && [ "$(ls "$gh_state/releases/$tag" | wc -l | tr -d " ")" -eq 6 ]'
check "the tip of master is marked latest" eval '[ "$(cat "$gh_state/latest")" = "$tag" ]'
check "the notes name the commit, Go version and hashes" eval 'grep -q "$commit" "$gh_state/releases/$tag/.notes" && grep -q go1.27.4 "$gh_state/releases/$tag/.notes" && grep -q "sums of this build" "$gh_state/releases/$tag/.notes"'

# Running again for the same commit does nothing.
: > "$gh_state/log"
run privatehosting-xyz/fleetd "$commit" "$work/out"
check "a second run for a published build is a no-op" eval '[ "$status" -eq 0 ] && said "nothing to do" && ! called "release create" && ! called "release edit" && ! called "release delete"'

# Published with other files: fail, change nothing.
printf 'other sums\n' > "$gh_state/releases/$tag/sha256sum.txt"
: > "$gh_state/log"
run privatehosting-xyz/fleetd "$commit" "$work/out"
check "a published build with other files fails and is left alone" eval '[ "$status" -ne 0 ] && said "left as it is" && ! called "release create" && ! called "release edit" && ! called "release delete" && grep -q "other sums" "$gh_state/releases/$tag/sha256sum.txt"'

# Not the tip of master any more: published but not latest.
fresh "$other"
printf '%s\n' build-old > "$gh_state/latest"
run privatehosting-xyz/fleetd "$commit" "$work/out"
check "an older commit is published but not marked latest" eval '[ "$status" -eq 0 ] && published && [ "$(cat "$gh_state/latest")" = build-old ] && called "release edit $tag --repo privatehosting-xyz/fleetd --draft=false --latest=false"'

# A run that stopped after creating the draft: the next run replaces it.
fresh
mkdir -p "$gh_state/releases/$tag"
touch "$gh_state/releases/$tag/.draft"
run privatehosting-xyz/fleetd "$commit" "$work/out"
check "a stale draft is replaced and published" eval '[ "$status" -eq 0 ] && called "release delete $tag" && published'

# Publishing fails after the draft is made: it fails, and the next run recovers.
fresh
touch "$gh_state/fail-release-edit"
run privatehosting-xyz/fleetd "$commit" "$work/out"
check "a failed publish fails the run and leaves only a draft" eval '[ "$status" -ne 0 ] && [ -f "$gh_state/releases/$tag/.draft" ] && [ ! -f "$gh_state/tags/$tag" ]'
rm "$gh_state/fail-release-edit"
run privatehosting-xyz/fleetd "$commit" "$work/out"
check "the next run publishes it" eval '[ "$status" -eq 0 ] && published'

# Creating the draft fails: nothing is published.
fresh
touch "$gh_state/fail-release-create"
run privatehosting-xyz/fleetd "$commit" "$work/out"
check "a failed create fails the run" eval '[ "$status" -ne 0 ] && ! called "release edit"'

# A tag of that name pointing at another commit.
fresh
mkdir -p "$gh_state/tags"
printf '%s\n' "$other" > "$gh_state/tags/$tag"
run privatehosting-xyz/fleetd "$commit" "$work/out"
check "a tag pointing elsewhere is refused" eval '[ "$status" -ne 0 ] && said "already points at" && ! called "release create"'

# Bad input.
fresh
for args in "privatehosting-xyz/fleetd 0123456789ab $work/out" "privatehosting-xyz/fleetd ${commit}0 $work/out" \
	"privatehosting-xyz/fleetd 0123456789ABCDEF0123456789abcdef01234567 $work/out" "fleetd $commit $work/out" \
	"a/b/c $commit $work/out" "a/b;rm $commit $work/out" "privatehosting-xyz/fleetd $commit"; do
	# shellcheck disable=SC2086 # each case is a list of arguments
	run $args
	check "refuses '$args'" eval '[ "$status" -ne 0 ] && [ ! -s "$gh_state/log" ]'
done
rm "$work/out/dist/install.sh"
run privatehosting-xyz/fleetd "$commit" "$work/out"
check "a missing file is refused before anything is created" eval '[ "$status" -ne 0 ] && said "dist/install.sh is missing" && [ ! -s "$gh_state/log" ]'

if [ "$fails" -ne 0 ]; then
	printf '%d of %d release-publish tests failed\n' "$fails" "$total"
	exit 1
fi
printf 'all %d release-publish tests passed\n' "$total"
