# Recipes

A recipe sets a machine up for its class: ordered steps, each one of a small fixed set of actions
compiled into the daemon. The owner writes and signs recipes. Fleet only chooses which signed
recipe to apply and supplies the values the recipe declares. A Fleet server that is not
trustworthy can therefore make the daemon do only what the owner signed, with values inside the
grammar the owner wrote.

Recipes are applied by the daemon, which runs as root on Linux, under a systemd sandbox, and on
macOS, under a much weaker Seatbelt profile (see Privilege and The macOS sandbox in the
[README](../README.md), and [On macOS](#on-macos) below). The daemon offers the action only when it
also has an owner key built in. Builds of this repository have the owner's key from the commit
that added it on; a build with no owner key does not offer the action and refuses every apply with
`no_owner_key`, so a Fleet server can make it change nothing. On other systems, when the daemon
is not root, on macOS when the Seatbelt check fails, and on Linux when
`/proc` does not show the full sandbox in force (the daemon was installed with
`--sandbox minimal`, started by hand or by an edited unit, a mount has appeared where none may
be, or `/proc` lists a process that is not the daemon's own, such as one in a container), the daemon does not offer the action and refuses it with `unsupported`. The sandbox is read
from `/proc` again for every apply, again once the apply lock is held and again before each
step; a step it fails before stops the apply as `failed` with `unsupported`. Each refusal comes before the daemon reads or writes any
state, spends any seq or looks at the recipe.

The sandbox shapes what a step can reach. On Linux the daemon sees only the system's programs and
libraries, a few files of `/etc` (name resolution, time zone, TLS roots), its policy, its state,
`/etc/fleet` and `/opt/fleet`; everything else, `/home`, `/srv`, `/var/www`, the rest of `/etc`
and `/etc/systemd/system` among it, is not there. It writes only `/etc/fleet`, `/opt/fleet` and
its state. So:

- Files are written under `/etc/fleet/<recipe>/` and `/opt/fleet/<recipe>/`.
- A unit file is written to `/etc/fleet/<recipe>/units/<unit>` and systemd is asked, with
  `systemctl link`, to link it into `/etc/systemd/system/`; the daemon never writes there.
- An account is made by `useradd --system --user-group --no-create-home --no-log-init` in a
  transient unit of its own, `fleetd-account-<name>.service`, started with `systemd-run`. Its
  command line is fixed but for the name and home the recipe gives, both checked first. That unit
  can write `/etc` and nothing else of the system, and keeps only `CAP_CHOWN` (and
`CAP_BLOCK_SUSPEND`, unused, which keeps the daemon out of it; see the README), which is enough
  where the account files are root's with an owner write bit (the Debian family, mode 0640, and
  Arch, 0600). Where they are mode 0000 (the Red Hat family) useradd fails and the step with it:
  making accounts there is not supported. A home under `/var/lib/fleet` is named, never created.
  systemd stops useradd after 55 seconds.
- The daemon learns which accounts and `fleet-*` units exist from a snapshot: a helper,
  `fleetd snapshot`, run in its own transient unit `fleetd-snapshot.service` with no capability
but the unused `CAP_BLOCK_SUSPEND`,
  reads `/etc/passwd`, `/etc/group` (password fields dropped) and the `fleet-*` names in
  `/etc/systemd/system`, and writes them to `/run/fleetd`. It runs before each apply and after
  each account it makes. systemd stops it after 35 seconds.
- systemd kills either unit hard 5 seconds after it stops it (`TimeoutStopSec`), so an account
  step, useradd and then the helper at their worst, ends inside its two minutes; a step that runs
  out of time fails with `timeout`.
- A transient unit that fails, or whose `systemd-run` the daemon gives up on, is stopped and its
  failed state cleared (`systemctl stop` and `reset-failed`), so the next run under the same
  name is not blocked. A unit the kernel cannot kill (a process stuck on a dead network mount)
  cannot be cleared: it stays under its fixed name, and its step, or the machine's report, shows
  the error until it ends.

## Format

A recipe is one JSON object, at most 32 KiB, read strictly: unknown, repeated or wrong-case keys,
invalid UTF-8 and trailing data are refused.

```json
{
  "format": 1,
  "name": "web",
  "class": "worker",
  "os": "linux",
  "arch": ["amd64", "arm64"],
  "version": 3,
  "values": [
    {"name": "listen", "type": "ipv4-in-cidr", "cidr": "192.0.2.0/24"},
    {"name": "host", "type": "hostname-under-suffix", "suffix": "example.com"},
    {"name": "port", "type": "port"}
  ],
  "steps": [
    {"id": "account", "action": "account.ensure",
     "account": {"name": "fleet-web", "home": "/var/lib/fleet/web"}},
    {"id": "conf", "action": "file.put",
     "file": {"path": "/etc/fleet/web/web.conf", "mode": "0640", "owner": "fleet-web",
              "template": "conf", "content": "listen={{listen}}:{{port}}\nhost={{host}}\n",
              "sha256": "<hex sha256 of content>"}},
    {"id": "unit", "action": "unit.put",
     "unit": {"name": "fleet-web.service", "description": "Web", "user": "fleet-web",
              "exec": ["/opt/fleet/web/bin/web", "--config", "/etc/fleet/web/web.conf"],
              "environment": [{"name": "MODE", "value": "production"}],
              "restart": "on-failure", "credentials": []}},
    {"id": "enable", "action": "unit.enable", "name": "fleet-web.service"},
    {"id": "restart", "action": "unit.restart", "name": "fleet-web.service"}
  ]
}
```

| Field | Rule |
| --- | --- |
| `format` | `1`. Any other format is refused. |
| `name` | `[a-z][a-z0-9]{0,15}`: no hyphen, so the accounts and units named after it say which recipe they belong to |
| `class` | a machine class, as at enrollment |
| `os` | required: the one operating system the recipe is for, as Go names it (`GOOS`, such as `linux` or `darwin`). A name Go does not use, such as `macos`, makes the recipe invalid. |
| `arch` | optional: the architectures the recipe is for, as Go names them (`GOARCH`, such as `amd64` or `arm64`), each once. Omitted, the recipe is for any architecture; an empty list is invalid. |
| `version` | an integer from 1 to 2^31 - 1 |
| `values` | at most 16 declarations; names `[a-z][a-z0-9_]{0,31}`, each once |
| `steps` | 1 to 64 steps; ids `[a-z][a-z0-9-]{0,31}`, each once |

Each step sets exactly the one field its action takes: `file`, `fetch`, `account`, `unit`, or
`name` for `unit.enable`, `unit.restart` and `unit.remove`.

A recipe may touch only what is named after it, so one signed recipe can never overwrite another's
files, accounts or units:

| Resource | Allowed |
| --- | --- |
| files | below `/etc/fleet/<recipe>/` or `/opt/fleet/<recipe>/` |
| accounts | `fleet-<recipe>` or `fleet-<recipe>-<suffix>`, at most 32 bytes |
| account homes | `/opt/fleet/<recipe>` or `/var/lib/fleet/<recipe>`, or below |
| units | `fleet-<recipe>.service` or `fleet-<recipe>-<suffix>.service` |
| unit programs | below `/opt/fleet/<recipe>/`, not in its `data` directory |

`/opt/fleet/<recipe>/data` is the recipe's data directory: only the recipe's service writes in it
(see `data_dir` under `unit.put`). No `file.put` path, `file.fetch` path or unpack directory may be
it or below it, in any recipe, whether or not a unit asks for the directory.

A suffix is lower-case letters and digits in hyphen-separated words.

## Signature

The owner signs the exact recipe bytes with an Ed25519 SSH key:

```sh
ssh-keygen -Y sign -f owner_key -n fleet-recipe recipe.json   # writes recipe.json.sig
```

The signature is the armored `-----BEGIN SSH SIGNATURE-----` block, at most 4 KiB. The daemon
checks it with its own verifier (SSHSIG, Ed25519 keys only, hash `sha512` or `sha256`, namespace
`fleet-recipe`). A signature made for another namespace, by another key or over other bytes is
refused.

The keys the daemon trusts are built into the binary from `internal/recipe/owner_keys.pub`, one
`ssh-ed25519 <base64> [comment]` line each. The file in this repository holds the owner's one
Ed25519 public key, so a build from it applies only recipes that key signs. A file with no key
gives a build that does not offer `recipe.apply` and refuses every recipe with `no_owner_key`, and
a malformed file gives a build that trusts no key. Nothing at run time can add, replace or remove a
key: changing it means a new build. Someone building this repository for their own machines
replaces the key line with their own public key before building (see Owner key in the
[README](../README.md#owner-key)).

On a machine where root has turned on development mode, a recipe without a valid signature is
also applied. Every other check stays. See Development mode in the
[README](../README.md#development-mode).

## Values

Each declared value has a type and a grammar. Fleet must supply exactly the declared values, each
in its one canonical spelling, at most 253 bytes:

| Type | Parameter | Accepts |
| --- | --- | --- |
| `ipv4-in-cidr` | `cidr`, such as `192.0.2.0/24` | a dotted IPv4 address inside the range |
| `hostname-under-suffix` | `suffix`, such as `example.com` | a lower-case host name strictly below the suffix |
| `port` | none | 1 to 65535, no leading zero or sign |

Values go into file content only, never into paths, account or unit names, command lines or URLs
(a `file.fetch` step takes none).
Unit fields take no values at all. A `file.put` step names a template format:

- `none`: the content is written as it is; `{{` has no meaning.
- `conf`: each `{{name}}` is a slot for a declared value, which may hold only `A-Z a-z 0-9 . _ -`.
  A value that could end a line, start a comment, quote or expand is refused.
- `json`: each slot must sit inside a JSON string literal of the surrounding text, and not
  straight after a backslash; a template with a slot anywhere else is refused. The value is
  escaped as the inside of a JSON string, so it can only ever be string content.

In `conf` and `json` every `{{` must open a slot naming a declared value. `sha256` is the hex
SHA-256 of `content` as written in the recipe, before any substitution.

## On macOS

A recipe for `darwin` uses the same actions, checks, state and crash rules as on Linux, with
these differences, all checked when the recipe is read (`bad_recipe`) unless said otherwise:

- Files, fetched files and unpacked trees go under `/opt/fleet/<recipe>/` only. `/etc` on macOS is
  a symbolic link to `/private/etc`, which the walk refuses, so there is no `/etc/fleet`. The
  daemon never writes under `/Users`, `/Volumes` or any home folder, and its profile denies them.
- `account.ensure` makes a hidden account in the local directory with `dscl`: `IsHidden` 1, shell
  `/usr/bin/false`, password `*`, a group of its own with the same id, an id from 400 to 499 (the
  system range, kept out of the login window) that no user or group has, and the home the recipe
  gives, which must be `/opt/fleet/<recipe>` or below and is not created. `UniqueID` is written
  last, so a crash leaves a record the next run finishes with the same id. An existing account
  is checked as on Linux; `/usr/bin/false`, `/bin/false`, `/sbin/nologin` and `/usr/sbin/nologin`
  are the shells taken as no login.
- A unit is a launchd job in the system domain. `unit.put` writes
  `/Library/LaunchDaemons/xyz.privatehosting.<unit without .service>.plist`, root:wheel `0644`;
  the daemon never writes another plist there. The plist is generated from the typed fields and
  holds these keys and no others:
  - `Label`: `xyz.privatehosting.` and the unit name without `.service`;
  - `UserName`, `GroupName`: the unit's `user` and its group, never root;
  - `ProgramArguments`: `/usr/bin/sandbox-exec -p <the service profile>`, then `exec`;
  - `EnvironmentVariables`: the unit's `environment`, nothing else;
  - `RunAtLoad`: true;
  - `KeepAlive`: false for `restart: no`, `{SuccessfulExit: false}` for `on-failure`, true for
    `always`;
  - `WorkingDirectory` `/` and `Umask` `077`.

  Nothing a recipe gives becomes a key name, and every value is escaped for XML. No log paths are
  set: launchd, as root, would open them in a directory the service may own. `network` must be
  omitted or empty: there is no loopback limit on macOS. `data_dir` makes
  `/opt/fleet/<recipe>/data` as on Linux, but nothing stops the service writing anywhere else its
  account may write.
- `unit.put` of a plist the recipe has no fingerprint for first disables the job
  (`launchctl disable`), so launchd does not load it at boot before `unit.enable`. A darwin recipe
  must `unit.enable` a unit before it `unit.restart`s it.
- `unit.enable` runs `launchctl enable` when the job is disabled.
- `unit.restart` runs `launchctl bootout` if the job is loaded, then `bootstrap system` with its
  plist (read again and checked against the recipe right before), under the same conditions as on
  Linux.
- `unit.remove` disables the job, boots it out and waits until launchd no longer has it, deletes
  the plist, and checks again that the job is not loaded before it drops the fingerprint. The
  disabled override, the account and the data directory stay.

So a later recipe can install a service such as a model server: an account, a pinned archive
fetched and unpacked under `/opt/fleet/<recipe>/`, a plist that runs its binary as that account
with fixed variables, and start, stop and removal of the job; a newer version and `unit.remove`
take them back as on Linux. What the macOS sandbox does not give is listed in the README.

## Rules

An apply is checked in this order. Nothing on the machine changes until every check has passed,
and each refusal is the error code `refused` with the fixed word shown.

1. The platform applies recipes, the daemon runs as root and its sandbox is in force: on Linux
   `/proc/self` shows the full sandbox, on macOS the Seatbelt check passes (`unsupported`), and the build has an owner key (`no_owner_key`). Neither refusal reads or
   writes any state. The sandbox is checked again once the lock below is held, before the seq is
   spent, and again before every step.
2. The command carries a seq (`seq_required`).
3. No other apply is running, in this process or another (`apply_running`, code `busy`). A mutex
   and a non-blocking `flock` on `recipes.lock` in the state directory guard this.
4. The recipe state file reads (`state_error`).
5. The args are well formed (`bad_args`).
6. The signature checks against an owner key (`bad_signature`).
7. The signed bytes are a valid recipe for this daemon (`bad_recipe`).
8. The recipe's class is the machine's class (`wrong_class`).
9. The recipe's `os` is the one the daemon was built for, and its `arch`, when given, lists the
   architecture the daemon was built for (`wrong_platform`). These are compared with the
   daemon's own build, never with the facts it reports, and they are part of the signed bytes.
10. The command's seq is above every seq accepted before (`replayed`), and at most 2^20 above the
    last one (`bad_args`). The seq is then stored, so a command is used at most once even if a
    later check refuses it. Steps 5 to 9 spend no seq: only a recipe the owner signed for this
    class and platform can move it, so a server without one cannot lock applies out by sending a
    huge seq, and the step limit means one that holds a signed recipe would need about 2^43
    accepted applies to reach the top. A daemon stopped before the seq is stored has changed
    nothing.
11. The version is not below the highest version of this recipe tried before (`rollback`). The
    same version may be applied again.
12. Every value matches its declaration and renders into its slots (`bad_values`).
13. The fingerprints the apply could save for this recipe, those of the paths this version
    writes and of the unit files an earlier version wrote that are still linked, number at most
    64, the most the state file keeps per recipe (`too_many_files`). Nothing is changed and the
    state is as before but for the seq. Unlinking left-out units, or a version that writes fewer
    paths, lets a later apply through.

Before the agent hands a command to the recipe engine it has already checked that Fleet signed it,
for this machine and session, and that it has not expired (`expired`). An expired command does not
spend its seq.

## Actions

Each action looks at the machine first and changes only what differs, so running it again changes
nothing. A step reports only its status (`changed`, `unchanged` or `failed`) and, for the actions
that write a file, the SHA-256 of the file now in place. A failure is a fixed word: `symlink`,
`not_directory`, `not_regular`, `unsafe_directory`, `missing_parent`, `io`, `no_account`,
`account_mismatch`, `unit_exists`, `unit_changed`, `data_in_use`, `download`, `size_mismatch`,
`hash_mismatch`, `no_space`, `bad_archive`, `archive_too_large`, `timeout` or `system`, and on
macOS `loader_missing` (the loader job is not installed) or `loader_refused` (it refused to load
the job; its word is in the daemon's log). The word is all the fleet server gets: a failing step
is logged on the machine at error level with its index, id and action and the real error,
including up to 4 KiB of what a command wrote to standard error, on one line with control
characters replaced.

### file.put

Writes one file below `/etc/fleet/<recipe>/` or `/opt/fleet/<recipe>/`.

- The path is absolute and clean, at most 16 components of `[A-Za-z0-9_][A-Za-z0-9._-]*`.
- The mode is four octal digits with no setuid, setgid or sticky bit, and no write bit for others.
- The owner is `root` or an account an earlier `account.ensure` step of the recipe makes.
- The path is walked one component at a time with `openat` and `O_NOFOLLOW`, so no symbolic link
  is followed anywhere. Every directory walked through must be owned by root and not writable by
  group or others, or the step fails with `unsafe_directory`. An existing directory is used as it
  is and never changed: a tighter mode stays, and a looser one is refused rather than fixed.
  `/etc` or `/opt` must exist; a missing directory below them is made `0755`, owned by root,
  under a temporary name and then renamed into place without replacing anything, so it never
  exists half set up. A temporary directory left by a crash is removed by the next run.
- The file is written to a temporary name in the same directory, owned, moded and synced, then
  renamed over the target, and the directory is synced. A temporary file left by a crash is
  removed by the next write. Anything at the target that is not a regular file is refused.

Unit files are written only by `unit.put`, so its hardening cannot be left out.

### file.fetch

Downloads one file, pinned by size and SHA-256, to a path below `/opt/fleet/<recipe>/`, and
optionally unpacks it as an archive into a directory there.

```json
{"id": "model", "action": "file.fetch",
 "fetch": {"url": "https://downloads.example.com/web-1.2.tar.zst",
           "sha256": "<hex sha256 of the file>", "size": 73400320,
           "path": "/opt/fleet/web/dl/web-1.2.tar.zst", "mode": "0644", "owner": "root",
           "unpack": {"format": "tar.zst", "dir": "/opt/fleet/web/app",
                      "max_entries": 5000, "max_bytes": 268435456}}}
```

- `url`: `https://host[:port]/path`, at most 2048 bytes of printable ASCII with no space, quote,
  backslash or fragment. The host is a lower-case host name or a dotted IPv4 address; no user
  info. It takes no values.
- `sha256` is 64 lower-case hex digits; `size` is the exact size in bytes, 1 byte to 1 TiB.
- `path`, `mode` and `owner` follow the `file.put` rules, and the path must be below
  `/opt/fleet/<recipe>/`. The path is walked the same way.
- `unpack` is optional. `format` is `tar.gz` or `tar.zst`; `dir` is a path below
  `/opt/fleet/<recipe>/`; `max_entries` (1 to 1048576) and `max_bytes` (the bytes of all regular
  files, 1 byte to 1 TiB) are required. An archive to unpack must be owned by root, readable by
  it, and not writable by group or others.
- No two steps may name the same path. An unpack directory may not be, hold or lie inside any
  file a step writes (the archive included), nor nest with another unpack directory. A recipe
  writes at most 64 files and directories in all.

The download:

- HTTPS only, TLS 1.2 or later, checked against the system's certificate authorities. No proxy,
  no cookies, no credentials, no compression (`Accept-Encoding: identity`; a response with any
  other `Content-Encoding` fails with `download`). Only status 200 is accepted.
- At most 3 redirects, each to `https` with no user info; anything else fails with `download`.
- Every connection, the first and each redirect's, is made only to a public address: the address
  the name resolved to is checked as the connection is made, so loopback, private, link-local,
  unspecified, multicast, carrier-NAT and similar ranges fail with `download`, whatever DNS says.
- The free space of the destination's file system is checked against `size` first (`no_space`).
- The body is written to `.<name>.fleet-fetch` in the destination's directory, created new with
  `O_EXCL` and `O_NOFOLLOW`, mode `0600`, hashing as it goes. At most one byte past `size` is
  read, so a server that sends more cannot fill the disk. A `Content-Length` or a body of another
  size fails with `size_mismatch`; the wrong content fails with `hash_mismatch`. Either way the
  temporary file is removed and the file already at the path is left as it was.
- A file that matches is moded and owned (mode first, then owner), synced and renamed over the
  path, and the directory is synced.
- The step has its own deadline instead of the two-minute one: two minutes plus `size` at
  1 MiB/s, plus, with `unpack`, `size` and `max_bytes` together at 4 MiB/s, and never more than
  24 hours. A download that receives nothing for 60 seconds, or less than 64 KiB/s over any 60
  seconds, fails with `timeout` at once. A download cut off any of these ways fails with
  `timeout` and its temporary file is removed, so the next apply starts that file again.
- When the file at the path already has the pinned size and hash, nothing is downloaded. The
  daemon records a fingerprint of the file it wrote (device, inode, change time, size, mode, owner
  and hash); while the file still has it, the file is not read again. Otherwise the whole file is
  hashed.

The unpack runs only once the file at the path has matched its hash, and hashes the archive again
as it opens it:

- The free space of the file system that holds `dir` is checked against `max_bytes` first
  (`no_space`).
- The archive is unpacked into `.<dir>.fleet-unpack`, a new directory beside `dir`. Every entry
  is created with `openat`-style calls relative to it, never following a link.
- Refused with `bad_archive`: an absolute name, a name with a `.` or `..` component, hard links,
  device, fifo and socket entries, symbolic links with an absolute target, symbolic links that
  resolve outside the tree (followed through other links in the archive, up to 40 hops), writing
  through a symbolic link, an entry that already exists, and an archive that does not decompress
  or parse. Relative links that stay inside the tree, dangling or not, are kept.
- More entries than `max_entries` or more file bytes than `max_bytes` fail with
  `archive_too_large`. A full disk fails with `no_space`.
- Every file, directory and link is owned by root. Files keep their execute bits; setuid, setgid,
  sticky and every group and other write bit are dropped. Directories are at least `0700` and at
  most `0755`. So nothing in the tree is writable by a recipe's account.
- The tree is synced, then swapped in: with `dir` absent it is renamed into place; with `dir`
  present the two are exchanged in one atomic rename (`RENAME_EXCHANGE` on Linux) and the old tree
  is removed. A failed unpack removes its temporary tree and leaves `dir` as it was.
- The daemon records a fingerprint of `dir` tied to the archive's hash and the unpack fields, so
  applying the same step again leaves the tree alone. It does not look deeper than `dir` itself:
  a change made inside the root-owned tree by root is not undone until the archive changes.

### account.ensure

Makes a system account named for the recipe (see above) with its own group as its primary group,
no other group, the system's nologin shell and the given home. The home is not created. An
account of that name that already exists is never changed: if it is uid or gid 0, its primary
group is not a group of its own name (or shares its gid with another group), it has a login
shell, is in another group or has another home, the step fails with `account_mismatch`.

### unit.put

Writes `/etc/fleet/<recipe>/units/<unit>`, a unit named for the recipe (see above), mode `0644`,
owned by root, built from typed fields; nothing in it is substituted. If
`/etc/systemd/system/<unit>` is not yet a link to that file, it then runs `systemctl link` on it.
Anything else of that name there (a file, or a link elsewhere) fails the step and is left alone.
The file is pinned to the recipe: right before each `systemctl link`, `daemon-reload`, `enable`
and `restart` of the unit, in this step and in later steps and applies, the daemon reads it again
and checks it against the content the signed recipe gives. A file that differs or is gone fails
the step with `unit_changed` (a path that cannot be walked, with the word `file.put` would give),
and systemd is not asked.
`file.put` cannot write below `/etc/fleet/<recipe>/units/`.

- `user`: an account an earlier step makes; never root. The group is the account's own.
- `exec`: an absolute path under `/opt/fleet/<recipe>/`, then at most 31 arguments. Each word is
  quoted, with `%` and `$` doubled so systemd expands no specifier or variable.
- `environment`: at most 32 entries, names `[A-Z_][A-Z0-9_]*` (and on macOS not `DYLD_*`),
  quoted, `%` doubled.
- `restart`: `no`, `on-failure` or `always`.
- `data_dir`: `true` or omitted. With `true`, the unit gets
  `ReadWritePaths=/opt/fleet/<recipe>/data`, the one path it may write, and the step makes that
  directory before it writes the unit file: owned by `user` and its group, mode `0700`. A missing
  directory is made under a temporary name and renamed into place, as `file.put` makes one. A
  symbolic link or anything else that is not a directory at that path fails the step (`symlink`,
  `not_directory`) and is left alone, and the unit file is not written. An existing directory
  whose owner, group or mode differs gets them back (the step is then `changed`); what is in it
  is never changed. An existing directory that is not owned by `user` is taken over only when it
  is empty, as one an older daemon left (with root's files or an unpacked tree in it) may not be:
  otherwise the step fails with `data_in_use` and the directory is left as it is. Every unit of a
  recipe with `data_dir` runs as the same account.
- `network`: omitted, empty, or `loopback`. With `loopback` the unit gets `IPAddressDeny=any` and
  `IPAddressAllow=localhost`, so the kernel drops the service's IP packets to and from any
  address but `127.0.0.0/8` and `::1`. That is all it covers: a service on the machine that
  forwards (a local resolver, a proxy) still carries data out for it; `AF_UNIX` sockets are not
  limited; and the machine's own LAN addresses are not `localhost`, so the service cannot reach
  or be reached on them. systemd enforces these with cgroup BPF and skips them without an error
  where that is missing (some containers), so a service under `loopback` must also bind to
  `127.0.0.1` itself. `PrivateNetwork` is not used: the service stays reachable on `127.0.0.1`.
- `credentials`: reserved and must be empty.
- Every field is printable ASCII and does not end in a backslash, so no field can add a line or
  continue its line onto the next.

Every unit gets `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`,
`PrivateTmp=yes` and empty `CapabilityBoundingSet=` and `AmbientCapabilities=`, after the
recipe's own lines. No unit gets a device or memory rule (`PrivateDevices`, `DevicePolicy`,
`DeviceAllow`, `MemoryDenyWriteExecute`): a service may need the machine's devices, such as a
GPU, and to generate code at run time.

A unit running as root with no capabilities would pass the ptrace check behind the daemon's
`/proc`, so the machine would report `sandbox_processes` and refuse recipes while it ran (see
Other processes in the README). `unit.put` cannot write one: `user` is always a `fleet-*`
account, never root, and a process of another uid is out of the daemon's sight.

### unit.enable

Runs `systemctl daemon-reload`, then enables the unit if it is not enabled. The unit must be one an
earlier `unit.put` step of the recipe writes.

### unit.restart

Restarts a unit an earlier `unit.put` step writes, after a `daemon-reload`, when any of these
holds; otherwise it is `unchanged`:

- an earlier step of this apply changed something;
- this exact recipe and values never got past this step (an apply stopped by a crash after its
  changes but before the restart restarts on the next run);
- the unit is not active.

### unit.remove

Takes out a unit an earlier version of the recipe put, named in `name` (a unit named for the
recipe, see above). The unit is the recipe's when `/etc/systemd/system/<unit>` is the recipe's
link, or when the recipe state still has the fingerprint of its file. Anything else of that name
in `/etc/systemd/system` fails the step with `unit_exists` before anything is stopped.

For the recipe's unit, the step:

1. runs `systemctl stop`, whatever `systemctl is-active` says: a unit waiting to be restarted
   after a crash is not active, but systemd would start it again. It fails with `system` unless
   the unit is then `inactive` or `failed`.
2. if the link is there, checks the unit file against the fingerprint in the state, since
   `systemctl disable` reads its `[Install]` section. A file that differs, or one the state has
   no fingerprint for, fails the step with `unit_changed` before `disable`. A missing file
   passes, as there is nothing to read, so `disable` runs on a dangling link. `systemctl
   disable` removes the enablement links and the link `unit.put` made, and
   fails with `system` if the unit is still linked after.
3. deletes `/etc/fleet/<recipe>/units/<unit>` and any temporary file a crash left beside it, and
   runs `systemctl daemon-reload`.
4. stops the unit again and checks it is stopped, in case something started it before its file
   went, and only then drops the file's fingerprint from the recipe state.

A unit that is neither linked nor in the state and has no file is `unchanged`; a directory at the
file's path fails with `not_regular`.

The data directory and the unit's account stay: `unit.remove` deletes neither.

A recipe cannot both `unit.put` and `unit.remove` one unit, remove it twice, or `unit.enable` or
`unit.restart` it after removing it.

Commands are run with a fixed environment (`PATH`, `LC_ALL=C`, no pager, no colour), from `/`,
with every name after `--`. Each step has its own deadline, two minutes by default (a
`file.fetch` step's is set by its sizes, above), and is not cut off when the session ends; the
apply stops between steps with `interrupted` instead. The apply as a whole stops between steps with
`interrupted` once it has run 15 minutes plus the deadline of each `file.fetch` step in the
recipe, counted from its first step, so the sizes a recipe signs decide how long it may run. No
apply runs longer than 24 hours: at that point a running step is cut off as well (`timeout`) and
no further step starts.

## State and crash safety

The daemon keeps `recipes.json` in its state directory, written atomically, mode `0600`:

```json
{"recipes":{"web":{"hash":"<hex>","step":4,"version":3}},"seq":17,"version":1}
```

- `seq`: the highest command seq accepted.
- per recipe: the highest version tried, the hash of the last attempt, and the last step of that
  attempt that finished (`-1` for none), and the fingerprints of the files and unpacked
  directories the recipe wrote.

An apply works from the fingerprints of the paths this version writes and of the recipe's unit
files that are still linked; the others are dropped from the first save of the run. A unit a
later version leaves out stays linked, and `unit.remove` needs its fingerprint, which it drops
itself; once the unit is no longer linked (taken out by hand), the next apply drops it too. So no
save, during or after a run, holds more than check 13 allowed. A daemon from before this kept no
such fingerprint, so a unit it saw left out fails `unit.remove` with `unit_changed` on every
apply; that unit is taken out by hand (`systemctl disable --now <unit>` and deleting its file)
and the next `unit.remove` is then `unchanged`.

The hash is the hex SHA-256 of the SHA-256 of the recipe bytes followed by the canonical JSON of
the values. No value or file content is stored. A damaged or unknown state file refuses every
apply with `state_error`; it is never reset on its own.

The record is stored before the first step and after each step. Each action is idempotent and
every write is atomic, so if the daemon is killed at any instant, applying the same recipe again
converges on the same machine, and the restart rule above makes sure a pending restart is not
lost. `unit.remove` looks at each part afresh (the link, whether the unit runs, the file) and
keeps the file's fingerprint until the unit is seen stopped at the end, so a removal stopped at
any point is finished by the next apply.

`file.fetch` leaves `.<name>.fleet-fetch` files and `.<dir>.fleet-unpack` directories only while
it runs. One a killed daemon leaves behind is removed at the next start of the daemon and at the
start of the next apply, for every path the recipe state names, and before each download or unpack
of its path. At start the daemon also looks for them anywhere below `/opt/fleet/<recipe>/` of every
recipe in the state, so one left by a crash during the very first fetch of a path, before the state
names it, is removed too (the recipe is in the state before its first step runs). That search
enters only directories owned by root and not writable by group or others, never through a link,
does not enter the unpacked trees the state names or any recipe's data directory, and stops after
65536 names.

## Example: a local model server

[`examples/ollama.json`](examples/ollama.json) installs the Ollama model server on an
`inference` machine running Linux on `amd64` with an NVIDIA card, and
[`examples/ollama-remove.json`](examples/ollama-remove.json) takes it out again. They are drafts
for the owner to read, change and sign; this repository holds no signature for them. A test
(`internal/recipe/examples_test.go`) reads every file in `docs/examples` through the daemon's own
validator and checks the properties below, without reaching the network. The test cannot check
the release itself: the tag, size and hash in the example are the values it was written with, and
whoever signs it checks them again (see Before you sign).

The install recipe declares no values, so nothing Fleet sends can change what it does. Its steps:

1. `account.ensure` makes `fleet-ollama`, with `/opt/fleet/ollama/data` as its home. Ollama makes
   a key pair below `$HOME/.ollama` when it starts and will not serve without it, and the data
   directory is the one place the service may write.
2. `file.fetch` downloads `ollama-linux-amd64.tar.zst` of one release from
   `github.com/ollama/ollama/releases/download/<tag>/`, pinned by an exact size and SHA-256.
   GitHub answers with a redirect to its download host, which the fetch rules allow. The archive
   is kept at a fixed path, `/opt/fleet/ollama/dl/ollama-linux-amd64.tar.zst`, so a later version
   replaces it instead of leaving the old one behind. It is unpacked into `/opt/fleet/ollama/app`,
   where the example's archive holds `bin/ollama` and `lib/ollama/` with the CUDA libraries.
   `max_entries` and `max_bytes` are set just above the archive's own counts, so the free-space
   check asks for about what the tree needs, and an archive any larger fails closed.
3. `unit.put` writes `fleet-ollama.service`, running `/opt/fleet/ollama/app/bin/ollama serve` as
   `fleet-ollama` with `Restart=on-failure`, and with exactly these variables (the test refuses
   any other):
   - `OLLAMA_HOST=127.0.0.1:11434`: Ollama listens on the loopback address only (its default too,
     written out so the unit says it);
   - `OLLAMA_MODELS=/opt/fleet/ollama/data/models`: models are kept in the data directory;
   - `HOME=/opt/fleet/ollama/data`, the same as the account's home;

   and with `data_dir`, so the data directory is the one path the unit may write, and
   `network: loopback`, so the kernel also drops the service's packets to and from anything but
   `127.0.0.0/8` and `::1`. Where systemd cannot apply those lines (no cgroup BPF, as in some
   containers) it skips them without an error: the loopback limit is then not enforced, and the
   service can reach the network, so an `ollama pull` would download. It still cannot be reached
   from the network, because Ollama binds `127.0.0.1` itself.

   Like every recipe unit it has no device or memory rule, so the service reaches the GPU's device
   nodes and the CUDA runtime may generate code.
4. `unit.enable` and `unit.restart` start it, and restart it after each change.

Ollama's API has no authentication. Any process on the machine, of any user, can use it on
`127.0.0.1:11434`: run models, and create, copy or delete them, which can fill the disk that holds
the data directory. Put the server only on machines where every local user and service may do
that.

An upgrade is the same recipe at a higher version with the new tag, size and hash: the archive is
replaced, the new tree is swapped in for the old one atomically, and the unit restarts. The models
stay in the data directory.

The removal recipe is the same recipe (`ollama`) at a version above every install version applied,
with one `unit.remove` step: the daemon refuses a version below one it has tried, and only the
recipe that put a unit may take it out. A signed removal is like any signed recipe: the Fleet
server may apply it to any machine of its class, at any time, and once applied the rollback rule
refuses every install at its version or below on that machine. Sign a removal only when it is
wanted, and never give an install the version number a removal has. `unit.remove` deletes the
unit file and its link only. It leaves the account, the data directory with the models and the
server's private key (`data/.ollama/id_ed25519`), the unpacked tree and the archive in place.

### Before you sign

The example's values were taken from release `v0.40.19` on 2026-11-28. Check each again for the
release you sign:

1. The tag in `url` is the release wanted, published by the Ollama project on
   `github.com/ollama/ollama/releases`, and not a pre-release.
2. Fetch that release's `sha256sum.txt` yourself and compare the line for
   `ollama-linux-amd64.tar.zst` with `sha256`. Download the archive and check that its byte size
   is `size` and that its SHA-256 is the same.
3. List the archive (for example `zstd -dc ollama-linux-amd64.tar.zst | tar -tvf -`), count its
   entries and add up the sizes of its regular files. The example was built from 80 entries
   (`max_entries` 100) and 2674616386 bytes of files against `max_bytes` 2684354560, under 10 MB
   of headroom: a different build, even of the same version, that is larger fails closed with
   `archive_too_large`. Set both just above what you measure.
4. Confirm the archive has no hard links, device, fifo or socket entries, no absolute symbolic
   links and no `..` in a name or link target (the unpack refuses them with `bad_archive`, so the
   apply would fail), and that `bin/ollama` is where `exec` names it.
5. Read the unit fields and the environment list once more: the bind address must stay
   `127.0.0.1` and `network` must stay `loopback`.

### What the actions cannot yet express

The recipe leaves these out:

- Models. `network: loopback` stops the service from reaching any registry, so `ollama pull`
  fails, and `file.fetch` may not write into the data directory. The server starts with no models.
- Supplementary groups. Ollama's own installer adds its account to `video` and `render`.
  `account.ensure` has no field for them, and an account in any other group fails the step with
  `account_mismatch`. NVIDIA's device nodes are usually mode `0666` and need neither; an AMD card's
  `/dev/kfd` and render nodes would.
- Kernel modules. When `/dev/nvidia-uvm` is missing, the CUDA library makes it by running the
  setuid `nvidia-modprobe`, which `NoNewPrivileges=yes` and the empty capability set stop. The
  NVIDIA driver must be installed and its modules, `nvidia-uvm` among them, loaded at boot, outside
  the recipe.
- A restart delay. `unit.put` has no `RestartSec=`, so systemd's 100 ms default and its start limit
  apply, and a service that keeps failing at start is left failed after a few tries.
- Clean removal. `unit.remove` deletes only the unit file and its link; no action deletes a file
  another step wrote, an unpacked tree, the data directory or an account.

## Wire messages

The action is `recipe.apply@1`. The daemon lists it in its hello only when it can apply recipes
and has an owner key.

### Command

A `recipe.apply` command is signed by the server like every command and carries `seq` above 0. It
is the only action that may: a read-only command has `seq` 0, and a command with any other action
and a seq is refused. Fleet keeps one increasing counter per machine; the daemon accepts a seq
only if it is above every seq it accepted before, on any session, and at most 2^20 above the last
one, and stores it only once the recipe's signature, class and platform have checked (see Rules).

Args (`proto.RecipeApplyArgs`):

```json
{"recipe": "<base64 of the exact signed bytes>",
 "signature": "-----BEGIN SSH SIGNATURE-----\n...\n-----END SSH SIGNATURE-----\n",
 "values": {"listen": "192.0.2.10", "host": "www.example.com", "port": "8080"}}
```

### Step reports

As each step finishes the daemon sends a `recipe_step` message, before the command's result. Its
body is `proto.SignedRecipeStep`, signed with the machine key under the purpose `recipe-step`:

```json
{"step": {"machine": "<id>", "session": "<id>", "command": "<command id>",
          "recipe": "web", "version": 3, "hash": "<hex>",
          "status": {"index": 1, "step": "conf", "action": "file.put",
                     "status": "changed", "sha256": "<hex>"}},
 "sig": "<base64>"}
```

`error` is set, to one fixed word, exactly when `status` is `failed`. The server checks the report
with the machine's pinned key for the session it arrived on (`proto.VerifyRecipeStep`).

### Result

The result is a signed result as for every command.

- Refused before any step: `ok` false, error code `refused` (or `busy` for `apply_running`), one
  of the words above, no data.
- Every step finished: `ok` true, data `proto.RecipeApplyResult` with `done` true.
- A step failed, or the apply stopped between steps: error code `failed`, message `step_failed` or
  `interrupted`, and the same data with `done` false and the steps that ran.

```json
{"recipe": "web", "version": 3, "hash": "<hex>", "done": true,
 "steps": [{"index": 0, "step": "account", "action": "account.ensure", "status": "unchanged"}]}
```

A command sent again with the same id gets its first result back and is not run again.
