# fleetd

fleetd is a small daemon that keeps one outbound, authenticated websocket open to a Fleet
server and answers a fixed set of versioned actions. It never listens on a port.

## How it works

- **Identity.** At enrollment the daemon makes an Ed25519 machine key and keeps it in its state
  directory. The server has its own Ed25519 identity key. Its fingerprint is part of the
  enrollment code, so the daemon pins it before it ever talks to the server.
- **Enrollment.** An enrollment code is single-use and expires. It carries the server URL, the
  server identity fingerprint and a secret. The secret never leaves the machine: the daemon
  derives an Ed25519 code key from it and signs both nonces, the server identity, the URL and its
  new machine key with that key, so a relay can neither reuse it with another key nor replay it.
  The server stores only the code id and the code key's public half, so what it stores cannot
  enroll a machine; it checks the signature against the URL the code was issued under. The machine's class and
  role are chosen in Fleet when the code is made. The daemon never claims either; the signed
  answer tells it both.
- **Connection.** The daemon dials out over TLS and runs a handshake (hello, challenge, proof,
  welcome) in which both sides sign over fresh nonces, so replayed or forged handshakes fail. It
  sends heartbeats, reconnects with backoff when acks stop, and stops for good, with status 0,
  on a signed "removed" from the server.
- **Commands.** Every command is signed by the server identity, bound to this machine, this
  session and an expiry, and names an action and its version. Unknown fields, unknown actions and
  oversized messages are refused. There are two read-only actions, `daemon.ping@1` and
  `facts.report@1`, and one that changes the machine, `recipe.apply@1`.
- **Recipes.** A recipe is an owner-signed list of steps from a fixed set of actions (write a file
  under `/etc/fleet/<recipe>/` or `/opt/fleet/<recipe>/`, make a `fleet-<recipe>` account, write,
  enable and restart a hardened `fleet-<recipe>` unit). The owner's SSH keys are built into the
  binary; this repository holds none, so its builds refuse every recipe. Fleet chooses which
  signed recipe to apply and supplies only the typed values it declares. Applying needs Linux and
  a daemon running as root. This release does not run as root (see Privilege), so it does not
  offer `recipe.apply` and refuses it as `unsupported` without touching any state; running the
  daemon as root is a later change. See [docs/recipes.md](docs/recipes.md).
- **Facts.** Hostname, OS and version, distribution (from os-release), CPU architecture, package
  manager, init system, virtualization (`none`, `lxc`, `vm`, `other` or `unknown`, with detail
  and whether a container is unprivileged), which systemd sandbox the daemon runs under, and the
  daemon's own build (the commit it was built from).
- **Policy.** `/etc/fleetd/policy.json` is written by the installer, owned by root and read-only
  to the daemon. It names the one server the daemon may talk to and the mounts and services it
  may report on. The daemon refuses to run if its state names a different server.
- **Privilege.** The daemon runs as its own unprivileged user (`fleetd` on Linux, `_fleetd` on
  macOS), and refuses to run as root, so it cannot apply recipes, which need root and write
  outside the sandbox; that comes with a later change. An existing user of that name is used only if it is not uid
  or gid 0, has no login shell and is in no other group. Under systemd it runs sandboxed. With
  `--sandbox auto` (the default), if systemd cannot set up the namespaces the full sandbox needs,
  as in some containers, the installer falls back to a minimal one that keeps the system call,
  address family and memory restrictions, and the daemon reports which one it has.
- **What the sandbox does not do.** This release only reads: it cannot apply recipes. The daemon is an unprivileged user
  in no group, and file permissions alone keep it out of the data on the mounts it reports on
  (it can read what any user could); it needs only to `statfs` them, and the sandbox does not
  hide them, because hiding a path mounts
  an empty node over it and the numbers would then be for that node. Beyond the read-only system
  (`ProtectSystem=strict`), the sandbox hides only home directories: `ProtectHome=yes` and
  `InaccessiblePaths=` make `/home`, `/root` and `/run/user` inaccessible, and nothing else.
  The minimal sandbox hides none of them. `ProtectProc=invisible`, which hides other users'
  processes, needs systemd 247 or later; older systemd ignores it, and the daemon then sees the
  process list as any unprivileged user does.

## Install

Get the binary for your system from a release (see [Releases](#releases), or build it with
`scripts/release-build.sh`), make an enrollment code in Fleet, and run as root:

```sh
sudo ./fleetd install < code.txt
```

`fleetd install` copies itself to a fixed path, creates the daemon user with whatever tool the
system has (`systemd-sysusers`, `useradd` or `adduser` on Linux, `dscl` on macOS), writes the
policy, enrolls as the daemon user with the code read from stdin (typed at a terminal, it is
not shown), prints the machine key
fingerprint to compare in Fleet, and starts the service (a systemd unit, or the launchd daemon
`xyz.privatehosting.fleetd`). It succeeds only once the service is running. If it stops before
enrollment finishes, running it again carries on. It refuses a machine that is already enrolled,
or that Fleet removed: run `fleetd uninstall` first, then install with a new code.

Any directory missing on the way to those paths (such as `/usr/local/libexec` on a new Mac) is
made root-owned and mode 755 whatever the umask, and listed in `/etc/fleetd/created-dirs`. A
directory that is already there is left as it is: install stops, naming it, if it is not owned by
root, can be written by another user, or cannot be passed through by the daemon user. The one
exception is a directory an earlier fleetd install left at 700 with nothing under it, all the way
down, but fleetd's own entries, which is opened to 755. Links are followed one name at a
time, as the kernel does, at most 32 deep: every link met, however deep, must be root's, and every
directory a name is read from on the way must be root's, not writable by others, and passable. Just before
enrolling, install checks that the daemon user can reach and run the binary and use its state
directory, and names the directory that stops it if not. Only mode bits are read: extended ACLs
on macOS parent directories are not inspected, and the reach check does not count supplementary
groups (the daemon runs without them, so a directory passable only through one fails at
enrollment).

The binary installs itself instead of shipping as .deb, .pkg or AUR packages. One file then works
the same way on every supported system without assuming a package manager, and the paths, user,
unit and policy come from the same code that the tests check.

```
fleetd install [--mount PATH]... [--service NAME]... [--sandbox auto|full|minimal] [--dry-run] < code
fleetd uninstall [--dry-run]
fleetd fingerprint        # this machine's name and key fingerprint, to compare in Fleet
fleetd version
```

`--dry-run` prints every file and command without changing anything, and never prints the code.
`uninstall` stops the service and removes the binary, service file, policy, state and logs, the
directories listed in `created-dirs` that are empty by then, and the user if install created it. The machine stays listed in Fleet until it is removed there.

| | Linux | macOS |
|---|---|---|
| Binary | `/usr/lib/fleetd/fleetd` | `/usr/local/libexec/fleetd/fleetd` |
| Service | `/etc/systemd/system/fleetd.service` | `/Library/LaunchDaemons/xyz.privatehosting.fleetd.plist` |
| Policy | `/etc/fleetd/policy.json` | `/etc/fleetd/policy.json` |
| State | `/var/lib/fleetd` | `/var/db/fleetd` |
| Log | the journal | `/var/log/fleetd/fleetd.log` (directory owned by root) |

## Supported systems

There is one binary per target, built with cgo off: linux/amd64, linux/arm64, darwin/arm64 and
darwin/amd64. Linux needs systemd. If it is absent, the installer stops and says so.

| System | Arch | Status |
|---|---|---|
| macOS 13 and later | arm64, amd64 | expected; builds, unit tests and dry run |
| Ubuntu 22.04, 24.04 | amd64, arm64 | expected; installer tested against a fake root |
| Debian 12, 13 | amd64, arm64 | expected; installer tested against a fake root |
| Arch Linux | amd64 | expected; installer tested against a fake root |
| Other systemd Linux | amd64, arm64 | expected if `systemd-sysusers`, `useradd` or `adduser` exists |
| Linux without systemd | any | not supported |

A system moves to "tested" after a real install on it. None has one yet.

## Build and test

```sh
go vet ./...
go test -race ./...               # includes a cross-build of every target; -short skips it
shellcheck -s sh scripts/*.sh
scripts/install_test.sh           # install.sh against a file:// stand-in for the releases page
scripts/release-publish_test.sh   # the release workflow's publish step against a fake gh
scripts/release-build_test.sh     # two clones build identical files; commit first, it clones HEAD
```

The tests use in-process fake servers only, and they fail if anything tries to reach the network.

Modules are vendored in `vendor/`, so a build needs no network. After a change to `go.mod`, run
`go mod vendor` and commit the result.

## Releases

fleetd has no version numbers. A build is named by the commit it was built from: the full commit
hash, or its first 12 digits for short. `fleetd version` prints both, with the Go version and the
platform:

```
fleetd build 0123456789ab commit 0123456789abcdef0123456789abcdef01234567 go1.27.4 linux/amd64
```

### How a release is made

Every push to `master` makes one release, `build-<first 12 digits of the commit>`. The `release`
workflow runs the tests on Linux and macOS, builds the release files on both with
`scripts/release-build.sh`, and goes on only if the two builds are byte-identical. Then
`scripts/release-publish.sh` creates the release as a draft, attaches every file, and publishes
it, which creates the tag at that commit. A published release is never changed or replaced:
this repository is meant to run with GitHub's immutable releases on, which lock a release's files
and tag once it is published. The script refuses to publish when the setting is off (when the
workflow token cannot read the setting, the newest release's `immutable` flag stands in), and
after publishing it checks that the release is immutable, that its tag points at the commit, and
that its files and their digests are exactly the ones built. Any GitHub error other than a
definite "not found" stops it. Running the workflow again for a commit that already has a
published release only runs those checks and changes nothing; it fails if they fail. A draft
left by a run that stopped part way is replaced, and a `build-` tag already pointing at another
commit stops the run. GitHub's latest release is always the release of the tip of `master`: a
release is published as latest only if its commit is the tip, and at the end each run hands
latest to the tip's release if that is published, so an older run never leaves itself as latest.
Before it does, the tip's release gets the same full check against its own `sha256sum.txt`; if it
fails, latest is left as it is and the run fails.

Each release has:

| File | What it is |
|---|---|
| `fleetd-linux-amd64`, `fleetd-linux-arm64`, `fleetd-darwin-arm64`, `fleetd-darwin-amd64` | the binaries |
| `install.sh` | the installer, the same file as `scripts/install.sh` at that commit |
| `sha256sum.txt` | the SHA-256 of each file above, in `sha256sum` format |

Only the publish job can write to the repository (`contents: write`), and only on a push to
`master`; the tests, the builds and the `test` workflow on pull requests can only read. The
workflows use no secrets, and the actions they use are pinned by commit.

### Installing from a release

`install.sh` takes the build and the expected SHA-256 of the binary, either one bare hash for this
machine or one `OS-ARCH=HASH` per platform, so one line fits every machine. Anything after `--`
goes to `fleetd install` unchanged:

```sh
sh install.sh BUILD HASH... [-- FLEETD-INSTALL-FLAGS...]
```

`BUILD` is a commit hash (12 to 40 lower-case hex digits) or `latest`. A commit downloads from
that build's own release, `releases/download/build-<first 12 digits>/`, however many builds came
after it; `latest` downloads from GitHub's latest release, `releases/latest/download/`. Either
way the hashes are what is trusted, so `latest` only installs if the newest build is the one the
hashes are for: when `master` has moved on, the hashes no longer match, and the installer stops
with "SHA-256 mismatch ... nothing was installed". A line meant to keep working should name its
build.

It finds the platform with `uname`, refuses anything other than Linux or macOS on amd64 or arm64,
and downloads `fleetd-OS-ARCH` over https (with `curl`, which keeps redirects to https too, or
else `wget`, whose `--https-only` does not cover redirects; the hash check makes either safe)
into a new directory only root can write to (under `/usr/lib` on Linux, `/private/tmp` on
macOS, so it is not on a `noexec` `/tmp`). It checks the SHA-256 with `sha256sum` or
`shasum -a 256`, and only then makes the file executable and runs `fleetd install` with it,
passing its own standard input through. The enrollment code is read by `fleetd install` as usual
(typed at a terminal, it is not shown); it is never an argument. The installer stops, having
installed nothing, if a hash does not match, no hash is given for this machine, or `curl` and
`wget`, or both hash tools, are missing. It needs root, as `fleetd install` does, unless
`-- --dry-run` is given. Its directory is removed when it exits.

A full line, with placeholders for the build and the hashes, looks like this. It downloads
`install.sh` into a new private directory, checks it against its own pinned hash (with
`sha256sum` if there is one, else `shasum -a 256`, so it runs on Linux and macOS alike), and only
then runs it:

```sh
d=$(mktemp -d) &&
  curl -fsSL --proto =https -o "$d/install.sh" https://github.com/privatehosting-xyz/fleetd/releases/download/build-0123456789ab/install.sh &&
  { if command -v sha256sum >/dev/null 2>&1; then h=$(sha256sum "$d/install.sh"); else h=$(shasum -a 256 "$d/install.sh"); fi; [ "${h%% *}" = INSTALL_SH_SHA256 ]; } &&
  sudo sh "$d/install.sh" 0123456789ab linux-amd64=HASH linux-arm64=HASH darwin-amd64=HASH darwin-arm64=HASH;
  rm -rf "$d"
```

`INSTALL_SH_SHA256` is the hash of that build's `install.sh`, from its `sha256sum.txt`.
`scripts/install_test.sh` checks that this line's hash check is the one it tests with each tool.

### Where the trust comes from

The releases page is a download location, not the thing that is trusted. The Fleet server, whose
own releases its owner signs, carries the expected SHA-256 of `install.sh` and of every fleetd
binary for the builds it supports, and shows the install line with those hashes in it. The line
checks `install.sh` before running it, and `install.sh` checks the binary before running it, so a
changed file on the releases page, or a changed download on the way, stops the install. Because
the builds are reproducible (below), anyone can rebuild a commit and confirm that the hashes Fleet
carries are those of this source.

### Verifying a download

```sh
curl -fsSLO https://github.com/privatehosting-xyz/fleetd/releases/download/build-0123456789ab/fleetd-linux-amd64
curl -fsSLO https://github.com/privatehosting-xyz/fleetd/releases/download/build-0123456789ab/sha256sum.txt
sha256sum -c --ignore-missing sha256sum.txt      # macOS: shasum -a 256 -c --ignore-missing sha256sum.txt
```

`sha256sum.txt` comes from the same page as the binary, so it only shows the download is intact.
To know the file is the one built from the source, compare it with the hash Fleet shows or with
your own build of the commit.

### Reproducing a build

`scripts/release-build.sh` builds the checked-out commit into `dist/fleetd-OS-ARCH`,
`dist/install.sh` and `dist/sha256sum.txt`. The same commit gives byte-identical files on any
machine with the Go version in `.go-version`:

- the script refuses any other Go version, and sets `GOTOOLCHAIN=local` so Go cannot switch;
- it sets `GOENV=off`, so settings saved with `go env -w` are ignored, and `GOWORK=off`;
- cgo is off, `-trimpath` drops build paths, `-buildvcs=false` and `-buildid=` leave out VCS
  information and build IDs, and the settings that change the output (`GOFLAGS`, `GOAMD64`,
  `GOARM64`, `GOEXPERIMENT`, `GOFIPS140`) are fixed whatever the environment says;
- modules come from `vendor/`, and the only value stamped in is the commit hash;
- it refuses a tree with any change or untracked file (`git status --porcelain` must be empty),
  so the commit it stamps is what was built.

`scripts/release-build_test.sh` checks this: it builds the current commit in two clones at
different paths with separate build caches, one with a hostile `go env` file and environment, and
compares the files.

To check a release:

```sh
git clone https://github.com/privatehosting-xyz/fleetd && cd fleetd
git checkout 0123456789abcdef0123456789abcdef01234567
scripts/release-build.sh
curl -fsSL https://github.com/privatehosting-xyz/fleetd/releases/download/build-0123456789ab/sha256sum.txt |
  diff - dist/sha256sum.txt && echo identical
```
