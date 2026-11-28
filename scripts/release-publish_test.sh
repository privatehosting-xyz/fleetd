#!/bin/sh
# Tests for scripts/release-publish.sh against a fake gh that keeps its releases and tags in a
# directory and answers like the GitHub API, so nothing here reaches GitHub. It needs jq.
#
# Usage: scripts/release-publish_test.sh
# The checks are strings for eval, expanded when they run.
# shellcheck disable=SC2016,SC2034
set -eu

here=$(cd "$(dirname "$0")" && pwd)
publish=$here/release-publish.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/fleetd-publish-test.XXXXXX")
trap 'rm -rf "$work"' EXIT
s=$work/gh

commit=0123456789abcdef0123456789abcdef01234567
other=fedcba9876543210fedcba9876543210fedcba98
tag=build-0123456789ab
othertag=build-fedcba987654

# The fake gh. A release is a directory rel/ID holding tag, created, a draft or immutable marker,
# and assets/ (digest-NAME overrides an asset's digest). tags/NAME holds a tag's commit, tip the
# tip of master, latest the id of the latest release, and setting one of on, off, forbidden-on and
# forbidden-off (the token cannot read the setting; on or off is what publishing does). Each line
# of fail is "GLOB CODE": a call whose "METHOD PATH" matches fails with that HTTP status. Every
# call is logged.
mkdir -p "$work/bin"
cat > "$work/bin/gh" << 'EOF'
#!/bin/sh
s=$GH_STATE
printf '%s\n' "$*" >> "$s/log"
if command -v sha256sum > /dev/null 2>&1; then
	sum() { sha256sum "$1" | cut -d ' ' -f 1; }
else
	sum() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
fi
release_json() {
	r=$s/rel/$1
	d=false; [ ! -f "$r/draft" ] || d=true
	i=false; [ ! -f "$r/immutable" ] || i=true
	printf '{"id":%s,"tag_name":"%s","draft":%s,"immutable":%s,"created_at":"%s","assets":[' "$1" "$(cat "$r/tag")" "$d" "$i" "$(cat "$r/created")"
	sep=
	for a in "$r"/assets/*; do
		[ -f "$a" ] || continue
		n=${a##*/}
		if [ -f "$r/digest-$n" ]; then dg=$(cat "$r/digest-$n"); else dg=sha256:$(sum "$a"); fi
		printf '%s{"name":"%s","digest":"%s"}' "$sep" "$n" "$dg"
		sep=,
	done
	printf ']}\n'
}
find_tag() {
	for r in "$s"/rel/*; do
		[ -d "$r" ] || continue
		[ "$(cat "$r/tag")" = "$1" ] && [ ! -f "$r/draft" ] && { printf '%s\n' "${r##*/}"; return 0; }
	done
	return 1
}
fail() { printf 'gh: %s (HTTP %s)\n' "$2" "$1" >&2; exit 1; }
nf() { fail 404 "Not Found"; }

if [ "$1 $2" = "release create" ]; then
	t=$3
	shift 3
	n=$(($(cat "$s/next") + 1)); printf '%s\n' "$n" > "$s/next"
	r=$s/rel/$n
	mkdir -p "$r/assets"
	printf '%s\n' "$t" > "$r/tag"; printf '%04d\n' "$n" > "$r/created"
	while [ "$#" -gt 0 ]; do
		case $1 in
		--target) printf '%s\n' "$2" > "$r/target"; shift 2 ;;
		--notes-file) cp "$2" "$r/notes"; shift 2 ;;
		--repo | --title) shift 2 ;;
		--draft) touch "$r/draft"; shift ;;
		*) cp "$1" "$r/assets/"; shift ;;
		esac
	done
	[ -f "$r/draft" ] || { echo "the fake only makes drafts" >&2; exit 1; }
	[ ! -f "$s/fail-create" ] || { rm -f "$r/assets/install.sh"; echo "upload failed" >&2; exit 1; }
	exit 0
fi
if [ "$1 $2" = "release download" ]; then
	id=$(find_tag "$3") || { echo "release not found" >&2; exit 1; }
	shift 3
	pat= dir=
	while [ "$#" -gt 0 ]; do
		case $1 in
		--pattern) pat=$2; shift 2 ;;
		--dir) dir=$2; shift 2 ;;
		--repo) shift 2 ;;
		*) echo "fake gh: unexpected download $1" >&2; exit 2 ;;
		esac
	done
	[ -f "$s/rel/$id/assets/$pat" ] || { echo "no assets match the file pattern" >&2; exit 1; }
	cp "$s/rel/$id/assets/$pat" "$dir/"
	exit 0
fi
[ "$1" = api ] || { echo "fake gh: unexpected $*" >&2; exit 2; }
shift
method=GET path= jq= draft= latest=
while [ "$#" -gt 0 ]; do
	case $1 in
	-X) method=$2; shift 2 ;;
	--jq) jq=$2; shift 2 ;;
	--paginate) shift ;;
	-F | -f)
		case $2 in
		draft=*) draft=${2#draft=} ;;
		make_latest=*) latest=${2#make_latest=} ;;
		esac
		shift 2
		;;
	*) path=$1; shift ;;
	esac
done
if [ -f "$s/fail" ]; then
	while read -r line; do
		code=${line##* } pat=${line% *}
		# shellcheck disable=SC2254 # the pattern is a glob
		case "$method $path" in $pat) fail "$code" "fake failure" ;; esac
	done < "$s/fail"
fi
out() { if [ -n "$jq" ]; then jq -r "$jq"; else cat; fi; }
p=${path#repos/*/*/}
case "$method $p" in
"GET releases?per_page=100")
	printf '['; sep=
	for r in "$s"/rel/*; do [ -d "$r" ] || continue; printf '%s' "$sep"; release_json "${r##*/}"; sep=,; done
	printf ']\n'
	;;
"GET releases/latest")
	[ -s "$s/latest" ] && [ -d "$s/rel/$(cat "$s/latest")" ] || nf
	release_json "$(cat "$s/latest")" | out
	;;
"GET releases/tags/"*)
	id=$(find_tag "${p#releases/tags/}") || nf
	release_json "$id" | out
	;;
"DELETE releases/"*)
	r=$s/rel/${p#releases/}
	[ -d "$r" ] || nf
	[ ! -f "$r/immutable" ] || fail 422 "immutable"
	rm -rf "$r"
	;;
"PATCH releases/"*)
	id=${p#releases/}
	r=$s/rel/$id
	[ -d "$r" ] || nf
	if [ "$draft" = false ]; then
		[ -f "$r/draft" ] || fail 422 "already published"
		t=$(cat "$r/tag")
		if [ -f "$s/tags/$t" ]; then
			[ "$(cat "$s/tags/$t")" = "$(cat "$r/target")" ] || fail 422 "tag exists elsewhere"
		else
			mkdir -p "$s/tags"; cp "$r/target" "$s/tags/$t"
		fi
		rm "$r/draft"
		case $(cat "$s/setting") in *on) touch "$r/immutable" ;; esac
	fi
	[ "$latest" != true ] || printf '%s\n' "$id" > "$s/latest"
	[ ! -f "$s/lie-publish" ] || fail 502 "Bad Gateway"
	printf '{}\n'
	;;
"GET git/ref/tags/"*)
	t=${p#git/ref/tags/}
	[ -f "$s/tags/$t" ] || nf
	printf '{"ref":"refs/tags/%s","object":{"type":"commit","sha":"%s"}}\n' "$t" "$(cat "$s/tags/$t")" | out
	;;
"GET commits/master")
	printf '{"sha":"%s"}\n' "$(cat "$s/tip")" | out
	;;
"GET immutable-releases")
	case $(cat "$s/setting") in
	on) printf '{"enabled":true,"enforced_by_owner":false}\n' | out ;;
	off) nf ;;
	forbidden-*) fail 403 "Resource not accessible by integration" ;;
	esac
	;;
*) echo "fake gh: unexpected api $method $path" >&2; exit 2 ;;
esac
EOF
chmod 0755 "$work/bin/gh"

# The build to publish.
mkdir -p "$work/out/dist"
(
	cd "$work/out/dist"
	for f in fleetd-darwin-amd64 fleetd-darwin-arm64 fleetd-linux-amd64 fleetd-linux-arm64 install.sh; do
		printf '%s\n' "$f" > "$f"
	done
	if command -v sha256sum > /dev/null 2>&1; then
		sha256sum fleetd-darwin-amd64 fleetd-darwin-arm64 fleetd-linux-amd64 fleetd-linux-arm64 install.sh > sha256sum.txt
	else
		shasum -a 256 fleetd-darwin-amd64 fleetd-darwin-arm64 fleetd-linux-amd64 fleetd-linux-arm64 install.sh > sha256sum.txt
	fi
)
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
		sed 's/^/     /' "$work/run.out" "$s/log" 2> /dev/null || true
		fails=$((fails + 1))
	fi
}

# fresh [TIP] [SETTING] starts an empty repository.
fresh() {
	rm -rf "$s"
	mkdir -p "$s/rel" "$s/tags"
	: > "$s/log"
	printf '0\n' > "$s/next"
	printf '%s\n' "${1:-$commit}" > "$s/tip"
	printf '%s\n' "${2:-on}" > "$s/setting"
}
run() {
	status=0
	PATH="$work/bin:$PATH" GH_STATE=$s sh "$publish" privatehosting-xyz/fleetd "$commit" "$work/out" > "$work/run.out" 2>&1 || status=$?
}
run_args() {
	status=0
	PATH="$work/bin:$PATH" GH_STATE=$s sh "$publish" "$@" > "$work/run.out" 2>&1 || status=$?
}
rel_of() {
	for r in "$s"/rel/*; do
		[ -d "$r" ] && [ "$(cat "$r/tag")" = "$1" ] && { printf '%s\n' "$r"; return 0; }
	done
	return 1
}
published() {
	r=$(rel_of "$tag") && [ ! -f "$r/draft" ] && [ -f "$r/immutable" ] &&
		[ "$(find "$r/assets" -type f | wc -l | tr -d ' ')" -eq 6 ] && [ "$(cat "$s/tags/$tag")" = "$commit" ]
}
nothing_published() { ! called "draft=false" && [ ! -f "$s/tags/$tag" ]; }
said() { grep -q -- "$1" "$work/run.out"; }
called() { grep -q -- "$1" "$s/log"; }
changed_nothing() { ! called "release create" && ! called "-X PATCH" && ! called "-X DELETE"; }
latest_is() { [ "$(cat "$s/latest" 2> /dev/null)" = "$(basename "$(rel_of "$1")")" ]; }
# publish_other TAG COMMIT [mutable] makes a published release of another build, as its own run
# would (with this build's files, which are what its sha256sum.txt lists).
publish_other() {
	n=$(($(cat "$s/next") + 1)); printf '%s\n' "$n" > "$s/next"
	mkdir -p "$s/rel/$n/assets"
	cp "$work/out/dist/"* "$s/rel/$n/assets/"
	printf '%s\n' "$1" > "$s/rel/$n/tag"; printf '%04d\n' "$n" > "$s/rel/$n/created"
	printf '%s\n' "$2" > "$s/tags/$1"
	[ "${3:-immutable}" != immutable ] || touch "$s/rel/$n/immutable"
}

# First publish.
fresh
run
check "publishes a new build as one immutable release with every file" eval '[ "$status" -eq 0 ] && published'
check "it was created as a draft, then published" eval 'called "release create $tag --repo privatehosting-xyz/fleetd --draft --target $commit" && called "draft=false"'
check "the tip of master is marked latest" eval 'latest_is "$tag"'
check "the notes name the commit, Go version and hashes" eval 'r=$(rel_of "$tag") && grep -q "$commit" "$r/notes" && grep -q go1.27.4 "$r/notes" && grep -q fleetd-linux-amd64 "$r/notes"'

# Running again for the same commit checks and does nothing.
: > "$s/log"
run
check "a second run for a published build is a no-op" eval '[ "$status" -eq 0 ] && said "nothing to do" && changed_nothing'

# Published with a file that differs, a missing file, an extra file: fail, change nothing.
r=$(rel_of "$tag")
printf 'sha256:%064d\n' 0 > "$r/digest-fleetd-linux-arm64"
: > "$s/log"
run
check "a published build with a different file fails and is left alone" eval '[ "$status" -ne 0 ] && said "other files" && changed_nothing'
rm "$r/digest-fleetd-linux-arm64"
mv "$r/assets/install.sh" "$work/install.sh.saved"
run
check "a published build missing a file fails" eval '[ "$status" -ne 0 ] && said "other files" && changed_nothing'
mv "$work/install.sh.saved" "$r/assets/install.sh"
printf 'x\n' > "$r/assets/extra"
run
check "a published build with an extra file fails" eval '[ "$status" -ne 0 ] && said "other files" && changed_nothing'
rm "$r/assets/extra"
printf '%s\n' "$other" > "$s/tags/$tag"
run
check "a published build whose tag points elsewhere fails" eval '[ "$status" -ne 0 ] && said "does not point at" && changed_nothing'
printf '%s\n' "$commit" > "$s/tags/$tag"
rm "$r/immutable"
run
check "a published build that is not immutable fails" eval '[ "$status" -ne 0 ] && said "not immutable" && changed_nothing'

# Immutable releases off: nothing is created.
fresh "$commit" off
run
check "immutable releases off refuses before creating anything" eval '[ "$status" -ne 0 ] && said "immutable releases are off" && changed_nothing'
# The token cannot read the setting: the newest release stands in.
fresh "$commit" forbidden-on
run
check "unreadable setting and no release yet: publishes, and the check after confirms immutable" eval '[ "$status" -eq 0 ] && published'
fresh "$commit" forbidden-off
run
check "unreadable setting, no release, setting off: fails after publishing as not immutable" eval '[ "$status" -ne 0 ] && said "not immutable"'
fresh "$commit" forbidden-off
publish_other build-aaaaaaaaaaaa aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa mutable
run
check "unreadable setting and a mutable newest release refuses before creating anything" eval '[ "$status" -ne 0 ] && said "look off" && changed_nothing'
fresh "$commit" forbidden-on
publish_other build-aaaaaaaaaaaa aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
run
check "unreadable setting and an immutable newest release publishes" eval '[ "$status" -eq 0 ] && published'

# Lookups that fail for any reason other than not found stop the run.
for f in "GET */releases?per_page=100 500" "GET */immutable-releases 500" "GET */git/ref/tags/* 502" "GET */commits/master 500"; do
	fresh
	printf '%s\n' "$f" > "$s/fail"
	run
	check "an error on '$f' stops the run before publishing" eval '[ "$status" -ne 0 ] && nothing_published'
done
# A transient error while a stale draft is there: the draft is not deleted, nothing is published.
fresh
mkdir -p "$s/rel/7/assets"
printf '%s\n' "$tag" > "$s/rel/7/tag"; printf '0007\n' > "$s/rel/7/created"; touch "$s/rel/7/draft"
printf '%s\n' "GET */git/ref/tags/* 500" > "$s/fail"
run
check "a transient error with a stale draft stops and keeps the draft" eval '[ "$status" -ne 0 ] && [ -d "$s/rel/7" ] && changed_nothing'
rm "$s/fail"
run
check "the next run replaces the stale draft and publishes" eval '[ "$status" -eq 0 ] && [ ! -d "$s/rel/7" ] && published'

# A tag of that name pushed at another commit before the release.
fresh
printf '%s\n' "$other" > "$s/tags/$tag"
run
check "a pre-pushed tag at another commit aborts" eval '[ "$status" -ne 0 ] && said "already exists and does not point at" && changed_nothing'
fresh
printf '%s\n' "$commit" > "$s/tags/$tag"
run
check "a pre-pushed tag at this commit is used" eval '[ "$status" -eq 0 ] && published'

# Creating the draft fails part way: nothing is published; the next run replaces the draft.
fresh
touch "$s/fail-create"
run
check "a failed create fails the run and publishes nothing" eval '[ "$status" -ne 0 ] && nothing_published'
rm "$s/fail-create"
run
check "the next run replaces the partial draft and publishes" eval '[ "$status" -eq 0 ] && published && [ "$(ls "$s/rel" | wc -l | tr -d " ")" -eq 1 ]'

# Publishing reports an error but went through: the next run finds it published and checks it.
fresh
touch "$s/lie-publish"
run
check "an error from the publish call fails the run" eval '[ "$status" -ne 0 ]'
rm "$s/lie-publish"
: > "$s/log"
run
check "the next run finds it published and leaves it" eval '[ "$status" -eq 0 ] && said "nothing to do" && changed_nothing'

# Latest.
fresh "$other"
publish_other build-old 1111111111111111111111111111111111111111
printf '%s\n' "$(basename "$(rel_of build-old)")" > "$s/latest"
run
check "an older commit whose tip has no release yet is published but not marked latest" eval '[ "$status" -eq 0 ] && published && latest_is build-old && called "make_latest=false"'
fresh "$other"
publish_other "$othertag" "$other"
printf '%s\n' "$(basename "$(rel_of "$othertag")")" > "$s/latest"
run
check "an older commit published after the tip leaves the tip as latest" eval '[ "$status" -eq 0 ] && published && latest_is "$othertag"'
# The race: this run saw itself as the tip, then the tip moved and its release was published
# first. The end check hands latest to the tip.
fresh
mv "$work/bin/gh" "$work/bin/gh.real"
cat > "$work/bin/gh" << EOF
#!/bin/sh
# After this run publishes, the tip moves to a commit whose release is already published.
case "\$*" in
*draft=false*)
	"$work/bin/gh.real" "\$@" || exit 1
	printf '%s\n' "$other" > "$s/tip"
	n=99; mkdir -p "$s/rel/\$n/assets"; printf '%s\n' "$othertag" > "$s/rel/\$n/tag"; printf '0099\n' > "$s/rel/\$n/created"
	cp "$work/out/dist/"* "$s/rel/\$n/assets/"; touch "$s/rel/\$n/immutable"
	printf '%s\n' "$other" > "$s/tags/$othertag"
	exit 0
	;;
esac
exec "$work/bin/gh.real" "\$@"
EOF
chmod 0755 "$work/bin/gh"
run
check "when the tip moves while publishing, the tip's release ends up latest" eval '[ "$status" -eq 0 ] && published && latest_is "$othertag" && said "marked $othertag as latest"'
mv "$work/bin/gh.real" "$work/bin/gh"
# The tip's release is checked in full before it is made latest.
tip_case() {
	fresh "$other"
	publish_other build-old 1111111111111111111111111111111111111111
	printf '%s\n' "$(basename "$(rel_of build-old)")" > "$s/latest"
	publish_other "$othertag" "$other" "$@"
}
tip_case
run
check "a good tip release that is not latest is made latest" eval '[ "$status" -eq 0 ] && published && latest_is "$othertag" && called "release download $othertag"'
tip_case mutable
run
check "a hand-published mutable release of the tip is not made latest" eval '[ "$status" -ne 0 ] && published && latest_is build-old && said "$othertag is published but not immutable; .*latest was left as it is" && ! called "make_latest=true"'
tip_case
printf '%s\n' "$commit" > "$s/tags/$othertag"
run
check "a tip release whose tag points elsewhere is not made latest" eval '[ "$status" -ne 0 ] && published && latest_is build-old && said "the tag $othertag does not point at $other; latest was left" && ! called "make_latest=true"'
tip_case
printf 'sha256:%064d\n' 0 > "$(rel_of "$othertag")/digest-fleetd-darwin-arm64"
run
check "a tip release with a file its sha256sum.txt does not list is not made latest" eval '[ "$status" -ne 0 ] && latest_is build-old && said "other files than its sha256sum.txt lists" && ! called "make_latest=true"'
tip_case
printf 'not a hash list\n' > "$(rel_of "$othertag")/assets/sha256sum.txt"
run
check "a tip release with a bad sha256sum.txt is not made latest" eval '[ "$status" -ne 0 ] && latest_is build-old && said "does not list the five files; latest was left" && ! called "make_latest=true"'
tip_case
rm "$(rel_of "$othertag")/assets/sha256sum.txt"
run
check "a tip release without sha256sum.txt is not made latest" eval '[ "$status" -ne 0 ] && latest_is build-old && said "downloading sha256sum.txt of $othertag failed" && ! called "make_latest=true"'
# The same check on the no-op path: a rerun of a published older build.
tip_case mutable
publish_other "$tag" "$commit"
: > "$s/log"
run
check "a rerun of a published build does not make a mutable tip release latest" eval '[ "$status" -ne 0 ] && latest_is build-old && changed_nothing'

# Bad input.
fresh
for args in "privatehosting-xyz/fleetd 0123456789ab $work/out" "privatehosting-xyz/fleetd ${commit}0 $work/out" \
	"privatehosting-xyz/fleetd 0123456789ABCDEF0123456789abcdef01234567 $work/out" "fleetd $commit $work/out" \
	"a/b/c $commit $work/out" "a/b;rm $commit $work/out" "privatehosting-xyz/fleetd $commit"; do
	# shellcheck disable=SC2086 # each case is a list of arguments
	run_args $args
	check "refuses '$args'" eval '[ "$status" -ne 0 ] && [ ! -s "$s/log" ]'
done
rm "$work/out/dist/install.sh"
run
check "a missing file is refused before anything is asked" eval '[ "$status" -ne 0 ] && said "dist/install.sh is missing" && [ ! -s "$s/log" ]'

if [ "$fails" -ne 0 ]; then
	printf '%d of %d release-publish tests failed\n' "$fails" "$total"
	exit 1
fi
printf 'all %d release-publish tests passed\n' "$total"
