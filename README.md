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
  oversized messages are refused. This release has two read-only actions: `daemon.ping@1` and
  `facts.report@1`.
- **Facts.** Hostname, OS and version, distribution (from os-release), CPU architecture, package
  manager, init system, virtualization (`none`, `lxc`, `vm`, `other` or `unknown`, with detail
  and whether a container is unprivileged), which systemd sandbox the daemon runs under, and the
  daemon's own version.
- **Policy.** `/etc/fleetd/policy.json` is written by the installer, owned by root and read-only
  to the daemon. It names the one server the daemon may talk to and the mounts and services it
  may report on. The daemon refuses to run if its state names a different server.
- **Privilege.** The daemon runs as its own unprivileged user (`fleetd` on Linux, `_fleetd` on
  macOS), and refuses to run as root. An existing user of that name is used only if it is not uid
  or gid 0, has no login shell and is in no other group. Under systemd it runs sandboxed. With
  `--sandbox auto` (the default), if systemd cannot set up the namespaces the full sandbox needs,
  as in some containers, the installer falls back to a minimal one that keeps the system call,
  address family and memory restrictions, and the daemon reports which one it has.
- **What the sandbox does not do.** This release only reads. The daemon is an unprivileged user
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

Get the binary for your system (see `scripts/build.sh`), make an enrollment code in Fleet, and
run as root:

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
`uninstall` stops the service and removes the binary, service file, policy, state and logs, and
the user if install created it. The machine stays listed in Fleet until it is removed there.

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
go test -race ./...     # includes a cross-build of every target; -short skips it
scripts/build.sh v0.1.0 # writes dist/fleetd-<os>-<arch> and SHA256SUMS
```

The tests use in-process fake servers only, and they fail if anything tries to reach the network.

Modules are vendored in `vendor/`, so a build needs no network. After a change to `go.mod`, run
`go mod vendor` and commit the result.
