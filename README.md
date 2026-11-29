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
  answer tells it both, with the machine's name. Name and class are independent: a machine
  named `box3` may be of class `inference`. The daemon checks only that each is well formed.
- **Connection.** The daemon dials out over TLS and runs a handshake (hello, challenge, proof,
  welcome) in which both sides sign over fresh nonces, so replayed or forged handshakes fail. It
  sends heartbeats, reconnects with backoff when acks stop, and stops for good, with status 0,
  on a signed "removed" from the server.
- **Commands.** Every command is signed by the server identity, bound to this machine, this
  session and an expiry, and names an action and its version. Unknown fields, unknown actions and
  oversized messages are refused. There are two read-only actions, `daemon.ping@1` and
  `facts.report@1`, four that change the machine, `recipe.apply@1`, `model.fetch@1`,
  `model.remove@1` and `daemon.update@1`, and `inference.chat@1`, which streams a chat from the
  model server on the machine's loopback.
- **Inference.** `inference.chat@1` sends one chat at a time to `127.0.0.1:11434/api/chat` (a
  constant; no redirects, no proxy) with a body built from a fixed set of fields, and streams the
  answer back as `inference.delta` messages ending in a machine-signed `inference.done` that
  carries the length and SHA-256 of the text. The daemon caps the rate, the hour's generation
  time, the context, the time and the size of each answer, and runs no chat while a recipe
  applies. See [docs/inference.md](docs/inference.md).
- **Recipes.** A recipe is an owner-signed list of steps from a fixed set of actions (write a file
  under `/etc/fleet/<recipe>/` or `/opt/fleet/<recipe>/`, make a `fleet-<recipe>` account, write,
  enable and restart a hardened `fleet-<recipe>` unit). The owner's SSH key is built into the
  binary from `internal/recipe/owner_keys.pub`, so builds of this repository apply only recipes
  that key signs (see [Owner key](#owner-key)). Fleet chooses which
  signed recipe to apply and supplies only the typed values it declares. The daemon applies
  recipes as root on Linux, under its systemd sandbox, and on macOS, under a much weaker Seatbelt
  profile (see Privilege and [The macOS sandbox](#the-macos-sandbox)). On macOS a recipe writes
  only under `/opt/fleet/<recipe>/`, and its units are launchd jobs. See
  [docs/recipes.md](docs/recipes.md), and
  [docs/examples](docs/examples) for an unsigned example that installs a local model server.
- **Models.** `model.fetch@1` loads one model into the local model server from an owner-signed
  model list that pins each blob by size and SHA-256 and names the hosts it may come from. The
  daemon downloads the blobs itself, inside its sandbox, into a root-only staging folder, checks
  them, and uploads them only to `127.0.0.1:11434`; `model.remove@1` deletes one. Like recipes they
  need Linux with the full sandbox, or macOS with its much weaker one. See [docs/models.md](docs/models.md), and
  [docs/examples/models/example-list.json](docs/examples/models/example-list.json) for an example list.
- **Updates.** `daemon.update@1` replaces the daemon with another build. Its arguments are only
  the build's platform, size, SHA-256, sequence and commit, and a one-time download token. The
  daemon downloads the build from the server it is enrolled with (no other URL, no redirects),
  checks the size and hash as it stages it, and hands it to the update job, which restarts the
  daemon on it and rolls back a build that does not come up. It is refused for another platform,
  a sequence not above the last committed, a second update, too little space, and while a recipe
  applies or a model action runs. How the update ends is reported by the daemon running after
  the restart, in every session until the server has read it. It is offered only as root, with
  the update job in place, and in development mode. See [docs/updates.md](docs/updates.md).
- **Facts.** Hostname, OS and version, distribution (from os-release), CPU architecture, package
  manager, init system, virtualization (`none`, `lxc`, `vm`, `other` or `unknown`, with detail
  and whether a container is unprivileged), whether the daemon runs as root (`privileged`), which
  systemd sandbox it runs under (`sandbox`: `full` or `minimal`, reported only once the daemon has
  checked in `/proc/self` that the restrictions are in force, so a daemon started by hand or by an
  edited unit reports none), the daemon's own build (the commit it was built from), and the GPUs.
  Each GPU reports its memory and `usable_mb`, the memory it may use for work: all of its own
  memory for a GPU that has some; on a Mac with Apple silicon, the limit set in the
  `iogpu.wired_limit_mb` sysctl, left out when that is 0 since the default macOS applies then
  cannot be read. The facts also carry the `class` the daemon stored at enrollment, for display:
  Fleet keeps its own record and never takes the class from the facts. A Mac also sends
  `mac_memory`, its memory in detail (see [docs/memory.md](docs/memory.md)), and
  `audio_mitigation`, the state of the audio daemon mitigation below. Every newer field is
  optional, so an older Fleet ignores it.
- **Audio daemon (macOS).** On a Mac with no one signed in at the screen, the daemon stops
  `/usr/libexec/audiomxd` with `SIGSTOP` when it has taken 30% or more of a core over three
  10-second samples, and resumes it with `SIGCONT` when someone signs in, when the mitigation is
  switched off, and when the daemon exits. It signals that one process only, after checking its
  pid, start time, executable file and user, and records each stop on disk before making it, so a daemon killed at
  any point resumes it at its next start. It is on by default; root switches it off with
  `/etc/fleetd/audio-mitigation-off`, and `sudo fleetd audio-resume` resumes by hand. See
  [docs/audio.md](docs/audio.md).
- **Model server.** The facts carry `model_server`, whether a local Ollama server answers and
  what it holds. The daemon makes two read-only GETs, `/api/version` and `/api/tags`, to
  `127.0.0.1:11434`: the address, port and paths are constants, nothing from Fleet, the policy or
  the environment (no proxy) can change them, the request has no headers beyond Go's defaults
  (`Host`, `User-Agent`, `Accept-Encoding` off), and redirects are not followed. The loopback
  connection is inside the sandbox (`AF_INET` is allowed, no address filter is set). The whole
  check has a 2 s limit and each answer is read up to 256 KiB. It never fails the report: on a
  refused connection, a timeout, a status other than 200, an oversize answer or one that does not
  parse, `up` is false and `reason` is one fixed word (`unreachable`, `timeout`, `bad_status`,
  `oversize`, `bad_answer`), never error text or response bytes. When up, the facts carry `kind`
  (`ollama`), `version` and `models`, each with `name`, `digest`, `size` (bytes),
  `parameter_size`, `quantization` and `family`, plus `checked_ms` (Unix milliseconds). Every
  string is limited to letters, digits and `. _ - : / +`, which JSON never escapes, so its
  encoded size is its length: a name is at most 128 bytes, any other string and the version 64.
  A version outside the set is `bad_answer`; a model with a string outside the set or over its
  limit is dropped and `truncated` is set, as it is when more than 64 models are held (the 65th
  entry is only checked for, nothing after it is read). When the facts are complete, with their
  errors list, Collect encodes them and, if they take more than 60 KiB (`CollectLimit`), replaces
  the `model_server` part by `up: false` with reason `oversize`. That limit is 2 KiB
  (`LateMargin`) under what an enrollment allows (`MaxFactsBytes`, 62 KiB, less than a result may
  carry), which leaves room for the fields the daemon adds afterwards (`privileged`, `sandbox`,
  `development_mode`, `class`, `audio_mitigation`, one `sandbox_` error word). So the model part is never why the facts are too large;
  the other facts are bounded by their own limits, not by this check.
  Any local user could answer on that port when no model server runs, so Fleet must treat
  `model_server` as display-only, self-reported data and never as proof of what runs there.
- **Policy.** `/etc/fleetd/policy.json` is written by the installer, owned by root and read-only
  to the daemon. It names the one server the daemon may talk to and the mounts and services it
  may report on. The daemon refuses to run if its state names a different server.
- **Privilege.** The daemon is one process running as root on both systems, so it can apply
  recipes: under systemd on Linux, and on macOS as the launchd job
  `xyz.privatehosting.fleetd` (no `UserName`, so root) started under `sandbox-exec`. `fleetd run`
  refuses to start as any other user; under launchd (`--launchd`) it exits 0 instead, so launchd
  does not restart it every 30 seconds. Older macOS releases ran the daemon as the user `_fleetd`
  and applied no recipes; an upgrade turns such an install into the root daemon (see Upgrade on
  macOS). The facts report `sandbox` as `full` or `minimal` on Linux and `seatbelt` on macOS.
  Root does not mean more trust: the daemon applies only recipes the built-in
  owner key signs, so a Fleet server, even a compromised one, can change the machine only as a
  recipe the owner signed allows. A build with no owner key built in refuses every recipe, and a
  Fleet server can then only enroll the machine, read its facts and ping it.

### The Linux sandbox

The unit itself holds no sandbox. `fleetd install` writes it as a drop-in,
`/etc/systemd/system/fleetd.service.d/zzzz-fleetd-sandbox.conf`, named to sort after a
container's own drop-ins (LXC's turns `NoNewPrivileges=` off for every service). Every list
setting is reset first, so the drop-in alone says what the sandbox is.

The full sandbox is an allowlist. The daemon's file system starts as an empty read-only tmpfs
(`TemporaryFileSystem=/:ro`) and holds only what is bound into it:

- Read-only: `/usr` (with `/usr/local` hidden again), `/bin`, `/sbin`, `/lib*`; a procfs of its
  own (below); at `/sys` an empty skeleton of directories, `/usr/lib/fleetd/sys`, with only the
  sysfs trees the facts read bound onto it (`devices`, `class`, `bus`, `module`, `hypervisor`,
  `firmware/devicetree`, `firmware/dmi`, `kernel/mm`), no cgroup, `efivarfs`, `bpffs` or other;
  from `/etc` only `os-release`, `resolv.conf`, `hosts`, `nsswitch.conf`, `host.conf`, `gai.conf`,
  `localtime`, `ld.so.cache` and the TLS roots (`/etc/ssl/certs`, `/etc/ssl/cert.pem`,
  `/etc/ssl/ca-bundle.pem`, `/etc/pki/tls/certs`, `/etc/pki/ca-trust/extracted`,
  `/etc/ca-certificates`); the policy `/etc/fleetd`; from `/run` only `/run/systemd/container`
  and the resolver's directory.
- Read-write: the state directory `/var/lib/fleetd`, `/etc/fleet` and `/opt/fleet`, the runtime
  directory `/run/fleetd` (root's, 0700, where the snapshot helper writes) and a private `/tmp`.
- Sockets: `/run/systemd/private` only, systemd's own socket, which `systemctl` and
  `systemd-run` use as root. Not the D-Bus system bus, not `/run/user`, not a container runtime's
  socket (`docker.sock`, `containerd`, `podman`, `incus`, `lxd`), not `/run/systemd/journal`.
- Devices: `PrivateDevices=yes`, plus the NVIDIA nodes `nvidia-smi` opens for the GPU facts, so
  root cannot read a disk device.
- No mount given with `--mount` is bound: the snapshot helper (below) measures them, so a
  reported mount under a hidden tree exposes nothing of it, not even itself, to the daemon.

Everything else (`/home`, `/root`, `/srv`, `/mnt`, `/media`, `/var` but the state directory,
`/opt` but `/opt/fleet`, all of `/etc` but the files above, `/etc/systemd/system` among it) is
not in the daemon's view at all. A directory made later, or a file system mounted later, outside
the bound trees is not there either.

The rest of the drop-in:

- `CapabilityBoundingSet=CAP_CHOWN` and an empty `AmbientCapabilities=`. `CAP_CHOWN` gives the
  files and directories a recipe writes to the account the recipe names. The daemon makes each
  one and sets its mode first, while it is still root's, so it needs neither `CAP_FOWNER` nor
  `CAP_DAC_OVERRIDE`: file permissions apply to it as to any process, though everything it sees
  is root's or its own.
- `NoNewPrivileges=yes`, `RestrictSUIDSGID=yes`, `UMask=0077`, `LockPersonality=yes`,
  `RestrictRealtime=yes`, `RestrictNamespaces=yes`, `MemoryDenyWriteExecute=yes`.
- `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` and `SystemCallArchitectures=native`.
- `SystemCallFilter=@system-service`, then `~@privileged @resources`, then `@chown` back, with
  `SystemCallErrorNumber=EPERM`.
- `ProtectProc=ptraceable` and `ReadOnlyPaths=/proc`, with `/proc/kallsyms` and `/proc/kcore`
  inaccessible: the daemon has a procfs of its own, mounted `hidepid=ptraceable` and read-only
  (see [Other processes](#other-processes)). `ProcSubset=pid` is not set: the facts read
  `/proc/cpuinfo`, `/proc/meminfo` and `/proc/uptime`.
- `ProtectKernelModules=yes`, `ProtectKernelLogs=yes`, `ProtectClock=yes`,
  `ProtectHostname=yes`. `ProtectKernelTunables` and `ProtectControlGroups` are not set: `/proc`
  is read-only as a whole and `/sys` holds no tunable or cgroup tree.

The daemon believes none of this from the unit. For every report and every apply it reads
`/proc/self/status` and `/proc/self/mountinfo` and calls the sandbox full only when no_new_privs
is set, a seccomp filter is in force, the bounding set is `CAP_CHOWN` alone, `/` is a read-only
tmpfs, `/usr` and the policy are read-only, `/proc` is a procfs mounted `hidepid=ptraceable` and
read-only, `/sys` is the read-only skeleton and not sysfs, and every mount point is one of the
allowlist above, with none read-write at or under a read-only tree (`/proc` and `/sys` included,
so a later `binfmt_misc`, `efivarfs`, `bpffs` or `configfs` mount there counts) or in `/etc`
outside `/etc/fleet`, `/proc` lists no process but the daemon and those it started, and the
snapshot helper counts no root thread the daemon could reach (see
[Other processes](#other-processes)). Only then does it offer and accept `recipe.apply`; the facts
report `sandbox: full`. Otherwise the facts have no `sandbox` key and their `errors` carry one
word for the first check that failed: `sandbox_filter` (no_new_privs, seccomp or `/proc/self/status`
unreadable), `sandbox_capabilities`, `sandbox_mounts`, `sandbox_proc`, `sandbox_sys`,
`sandbox_processes` or `sandbox_helper` (the snapshot helper failed or could not count root
threads). The same checks run under the apply lock before each step.

Two transient units the daemon starts with `systemd-run` have their own sandbox, set as unit
properties and again as drop-ins: `fleetd-account-<name>.service` runs `useradd` with a fixed
command line, may write `/etc` only and keeps `CAP_CHOWN` and `CAP_BLOCK_SUSPEND` (see
[docs/recipes.md](docs/recipes.md)); `fleetd-snapshot.service` runs `fleetd snapshot`, which
keeps only `CAP_BLOCK_SUSPEND`, makes itself non-dumpable, may write `/run/fleetd` only and copies
out what the daemon cannot see:
`/etc/passwd` and `/etc/group` without password fields, the `fleet-*` names in
`/etc/systemd/system`, the size of the reported mounts and how many root threads the daemon
could reach (see [What the sandbox does not guarantee](#what-the-sandbox-does-not-guarantee)).
systemd stops useradd after 55 seconds and the helper after 35, and kills either hard 5 seconds
later. A helper the kernel cannot kill (stuck on a dead network mount) cannot be cleared: its
unit stays under its fixed name and the machine reports the error (`sandbox_helper`, disks
not measured) until it ends.

`fleetd install` writes the full sandbox. If systemd on a machine cannot set it up (the start
fails with exit status 226), install fails and says so; it does not fall back.
`--sandbox minimal` must be asked for: it keeps no capability, the filter and no_new_privs, but
has no namespace of its own, so the daemon can read everything root can, including client data.
**It does not meet the rule that the daemon cannot read client data.** Under it the daemon reports
`sandbox: minimal`, does not offer `recipe.apply` and refuses every recipe.

Tested in an Ubuntu 24.04 VM (systemd 255) and an unprivileged Arch LXC container (systemd 262)
with nesting off and on: the full sandbox starts and verifies in each.

### Other processes

Every process runs as root, so the rule that keeps the daemon out of other processes is the
kernel's ptrace access check, which `hidepid=ptraceable` applies to `/proc` itself: a process
whose capabilities are not a subset of the daemon's, or that is not dumpable, is not listed, and
its `/proc/<pid>` (`root`, `cwd`, `fd`, `environ`, `cmdline`) cannot be opened. Missing
capabilities in the daemon do not do this on their own: a same-uid process with fewer
capabilities passes the check.

- Most processes outside the sandbox (systemd, most services, logins) keep capabilities the
  daemon has not, so it does not see them. Not all do: a root process with no capabilities, or
  `CAP_CHOWN` alone, passes the check. Common ones are services with an empty bounding set,
  such as `systemd-localed` (started on demand over D-Bus, for `localectl`, and gone again
  after a short idle time), and root containers started with every capability dropped (for
  example `--cap-drop=ALL` without a user namespace). While such a process runs, the machine
  reports `sandbox_processes` (see below) and recipes are refused.
- A unit a recipe writes never runs as root: its user must be a `fleet-*` account the recipe
  makes, so the uid differs and the daemon does not see it.
- Being uid 0, the daemon can send a signal to any other root process on the machine, seen in
  `/proc` or not, which needs code execution in the daemon.
- The two transient units are root and see more than the daemon (useradd writes `/etc`, the
  helper reads all of it), so each holds `CAP_BLOCK_SUSPEND`, which the daemon's bounding set
  lacks and none of the units' directives take away (`ProtectClock` takes `CAP_SYS_TIME` and
  `CAP_WAKE_ALARM`, `PrivateDevices` `CAP_MKNOD` and `CAP_SYS_RAWIO`). The helper also makes
  itself non-dumpable before it reads anything. The helper refuses to run without the marker
  in its bounding set.
- A non-root user for the helper (`DynamicUser=`) is not used: the daemon, without
  `CAP_DAC_OVERRIDE`, could not read what it writes, and it could not read root's files.
- A process in an unprivileged container on the machine (a user namespace root owns) passes the
  check: the daemon would see it in `/proc` and could reach its files through
  `/proc/<pid>/root`. So the daemon calls the sandbox full only while `/proc` lists no process
  but itself and those it started (and theirs); any other process listed, or `/proc` that cannot
  be read, makes it not full with `sandbox_processes`, and recipes are refused until it is gone.
  A plain VM, or a container with nothing nested in it, stays full; a host running unprivileged
  containers, or a container running a nested one, is not full while they run.
- `PrivatePIDs=yes` would hide such processes, but it is not set: in a PID namespace of its own
  the daemon sees no pid for systemd, and `systemctl` and `systemd-run` (systemd 262 tested)
  then refuse the private socket, so no unit could be managed.

### What the sandbox does not guarantee

- The sandbox limits what the daemon itself reads and writes. It does not limit what the daemon
  can ask systemd to do: through `/run/systemd/private` it can link, enable and start `fleet-*`
  units, and start the two transient units, and those run outside its sandbox. Code execution in
  the daemon together with a valid owner-signed recipe is therefore root on the machine. The
  control is the owner signature: the daemon applies only recipes the built-in owner key signs,
  runs only actions the pinned server identity signs, and a build with no owner key refuses every
  recipe. An attacker running code in the daemon without such a recipe can still talk to systemd
  as root; the sandbox does not stop that.
- A file bound on its own (`resolv.conf`, `hosts`, `localtime`) is the file as it was at start;
  one replaced later by rename is seen at the next start.
- A file system mounted later inside a bound tree shows up in the daemon's view. Under the state,
  `/etc/fleet` or `/opt/fleet` that is allowed; anywhere else in the allowlist, or read-write under
  a read-only tree, the daemon stops calling the sandbox full and refuses recipes until it is
  gone. A file system mounted later outside the bound trees is not seen.
- The process check runs at each report, under the apply lock and before each step, not in
  between: a container process that starts after a check is in the daemon's reach until the next
  check calls the sandbox not full.
- The daemon's own `/proc` lists a process by its main thread. A thread that drops its
  capabilities on its own, in a process whose main thread keeps them, is not listed there (nor
  under that process's `task`), yet its `/proc/<tid>` can be opened, `root` included. The
  snapshot helper, which sees the host's whole `/proc`, therefore reads the `status` of every
  thread (`/proc/<pid>/task/<tid>`) and counts those with uid 0 and no permitted capability but
  `CAP_CHOWN` outside the daemon's own cgroup; it hands the daemon a count only. While the count
  is not 0 the machine reports `sandbox_processes`; while the helper failed or could not count
  (its `/proc` mounted with `hidepid`, more than 65536 threads, a helper of an older fleetd) it
  reports `sandbox_helper`. Either way recipes are refused. The
  helper runs at most once a minute (about 10 milliseconds for the scan in the test VM), so a
  thread that drops its capabilities after a scan is in the daemon's reach until the next one.
  Still not caught: a root process that moves itself into the daemon's cgroup, which only root
  outside the sandbox can arrange.
- With SELinux enforcing, `NoNewPrivileges=yes` stops domain transitions, so `useradd` runs in
  the daemon's domain; a policy that needs the transition makes account steps fail.
- `useradd` on a system set to create mail spools tries `/var/spool/mail`, which it may not
  write; it warns and goes on.
- `AF_NETLINK` is not allowed, so `useradd` cannot send audit records; it goes on without them.

### The macOS sandbox

macOS has no systemd and no mount namespaces, so the Linux sandbox has no counterpart there. The
daemon runs under `sandbox-exec(1)` with a fixed Seatbelt profile, and every service a recipe
starts runs under a stricter one (both in `internal/seatbelt`).

**The daemon profile** allows everything but reading the contents or extended attributes of, or
writing anything in:

- home folders, `/Users`;
- mounted volumes, `/Volumes` (external disks, disk images, network shares, Time Machine
  snapshots);
- root's home, `/private/var/root`;
- the swap files, `/private/var/vm` and `/System/Volumes/VM`;
- the file versions and Spotlight index, `/.DocumentRevisions-V100` and `/.Spotlight-V100`,
  which hold copies of people's files;
- the disk devices, `/dev/disk*` and `/dev/rdisk*`.

The same directories are named again under `/System/Volumes/Data`, where the data volume's
firmlinks may name them.

It also denies writing, though not reading:

- fleetd's policy directory, `/private/etc/fleetd`, which holds the policy and the development
  mode file. The daemon only reads them; `fleetd install` writes them, outside the sandbox. The
  macOS update job trusts that file as root's, so the daemon must not be able to create it;
- what cron, at and periodic run as root on a schedule: the cron and at queues in
  `/private/var/at` (`/usr/lib/cron` is a link there), `/private/etc/crontab`, the periodic
  scripts in `/private/etc/periodic` and their configuration, `/private/etc/periodic.conf` and
  `/private/etc/defaults/periodic.conf`;
- what takes effect the next time a person or a root process signs in or starts a shell: the
  SSH server's configuration, `/private/etc/ssh`; PAM's, `/private/etc/pam.d`; the shells'
  system startup files, `/private/etc/zshrc`, `zprofile`, `zshenv`, `zlogin`, `zlogout`,
  `profile` and `bashrc`; sudo's rules, `/private/etc/sudoers` and `/private/etc/sudoers.d`; and
  the authorization plugins, `/Library/Security/SecurityAgentPlugins`;
- the authorization database, `/private/var/db/auth.db` and its SQLite journal files
  (`auth.db-wal`, `auth.db-shm`), whose rules decide who may do what the system asks an
  administrator's approval for;
- the system `PATH`: its list, `/private/etc/paths` and `/private/etc/paths.d`, and the
  directories outside the sealed system volume that a person's or root's `PATH` commonly holds,
  `/usr/local/bin` and `/usr/local/sbin`, and Homebrew's `/opt/homebrew/bin` and
  `/opt/homebrew/sbin`, whose programs a person or a root shell would run by name. The daemon
  writes none of them (its program directory is `/usr/local/libexec/fleetd`, recipes write
  under `/opt/fleet`).

Each of these is named again under `/System/Volumes/Data`. A rule on a path holds only while the
path keeps its name, so the directories above them, `/private`, `/private/etc`,
`/private/etc/defaults`, `/private/var`, `/private/var/db`, `/Library`, `/Library/Security`,
`/usr`, `/usr/local`, `/opt` and `/opt/homebrew` (and their `/System/Volumes/Data` twins), may not themselves be written: not renamed, removed or replaced,
though files may still be made in them.

```
(version 1)(allow default)(deny file-read-data file-read-xattr file-write*
  (subpath "/Users") (subpath "/Volumes") (subpath "/private/var/root") ...
  (regex #"^/dev/r?disk[0-9]"))
(deny file-write* (subpath "/private/etc/fleetd") (subpath "/private/etc/crontab") ...
  (subpath "/private/etc/sudoers.d") ... (subpath "/private/var/at") ...)
(deny file-write* (literal "/private") (literal "/private/etc") ... (literal "/Library/Security") ...)
```

The macOS tests check, as root on the CI runner and under both profiles, that a file cannot be
made in each of these directories (`/private/etc/fleetd`, the cron and at queues, the periodic
scripts, `ssh`, `pam.d`, `sudoers.d`, the authorization plugins, `paths.d`,
`/usr/local/bin`, at both paths where it has two, `/usr/local/sbin`, `/opt/homebrew/bin` and
`/opt/homebrew/sbin`; where one is not there, the first missing directory on the way cannot be
made either) and that the startup files, `sudoers`,
`/private/etc/paths` and, where it exists, `auth.db` cannot be touched, while root outside the
profile can do both. The daemon's profile still writes in `/usr/local` and `/opt` themselves. They also check that `/private/etc/defaults`, `/Library/Security` and the data
volume's `/private/etc/defaults` cannot be renamed, while root outside the profile can rename
`/private/etc/defaults`. Renaming `/private`, `/private/etc` or `/private/var` is not tried, since
a runner where one went through could not put it back. That those rules are in both profiles is
checked on every platform.

**The service profile** is the daemon profile with three more rules, against a service having
something else start a program for it outside any profile:

```
(deny job-creation)
(deny process-exec (literal "/bin/launchctl") (literal "/usr/bin/crontab") (literal "/usr/bin/at")
  (literal "/usr/bin/atq") (literal "/usr/bin/atrm") (literal "/usr/bin/batch")
  (literal "/usr/bin/osascript") (literal "/usr/bin/open"))
(deny file-write* (subpath "/private/var/at") (subpath "/System/Volumes/Data/private/var/at"))
```

- `job-creation` has launchd refuse a job submitted from inside the profile (`launchctl submit`,
  `load` or `bootstrap`, into any domain). This is what stops a service that talks to launchd
  itself, or runs a copy of `launchctl` the exec rule does not name.
- The exec rule stops `crontab`, `at` and `batch`, and `osascript` and `open`, which reach the
  apps of a signed-in user. `crontab` and `at` are set-user-id root, so a copy of them could not
  write the queues; the queues in `/private/var/at` are denied as well, as in the daemon
  profile.
- The daemon profile has neither of the first two rules, since the daemon runs `launchctl`
  itself to enable, disable and look at its jobs. launchd still refuses to bootstrap a job for a caller in
  any sandbox, so the daemon loads and unloads jobs through the loader job (below).
- The macOS tests run `launchctl submit` (through a copy), `crontab` and `at` under the service
  profile on the CI runner and check that each is refused and that no job appears.

**The loader job.** `xyz.privatehosting.fleetd-loader` is a second launchd job, run as
`fleetd loader --launchd`, as root and with no sandbox; it uses no network. It runs its own copy
of the binary, `/private/var/root/.fleetd-loader/fleetd` (root:wheel, mode 0500, in a directory
of root's at 0700), which the daemon profile keeps the daemon out of, so the daemon cannot change
what the loader runs. `fleetd install` and an upgrade write that copy and the job's plist to
`/Library/LaunchDaemons` and load it before the daemon; `fleetd uninstall` unloads it after the
daemon and removes the plist and the directory with the copy. It does two things: load, unload
or reload one recipe's job in the system domain, and, as the macOS update job, carry out the
update the daemon left in its exchange (see [docs/updates.md](docs/updates.md)).

- **Requests.** The daemon writes a request to `/var/db/fleetd-loader` (root's, mode 0700): a
  file in `tmp/` renamed into `req/`, holding an operation (`load`, `unload`, `reload` or
  `update`) and a unit name (none for `update`), never a path or a command. launchd starts the
  loader while `req/` is not empty (`QueueDirectories`), and also at load and every 60 seconds
  (`RunAtLoad`, `StartInterval`) so a pending update commits or rolls back at its deadline; each
  start does that first, and the loader exits once `req/` is empty. The loader opens the queue
  once, checks on the open directory that it is root's and 0700, and does every later step
  through that open directory, so a link put in place of `req/`, `res/`, `tmp/` or the queue
  itself is not followed. It removes an entry only with a single unlink that does not follow a
  link; a directory left in `req/` is logged and left there. The loader answers with
  success, a refusal word, or launchctl's error with its standard error cut to 4 KiB, written to
  `res/` the same way, and only then removes the request. The daemon waits at most 90 seconds,
  looking less often as it waits, and removes its request and answer whatever happens.
- **Kills.** Each operation can be run again with the same end. A loader killed at any point is
  started again by launchd for the request still in `req/`; one killed after it answered only
  removes the request. A reload that was done but not answered is done again, which restarts the
  service once more. A daemon killed while it waits leaves files it removes before its next
  request.
- **Checks.** The unit must be a recipe's (`fleet-<recipe>[-<suffix>].service`, label
  `xyz.privatehosting.<unit>`); the daemon's and the loader's own labels are refused. The loader
  opens `/Library/LaunchDaemons/<label>.plist` without following a link and checks, on that open
  descriptor, that it is a regular file with one link, owned by root:wheel and writable by root
  alone, at most 64 KiB. The property list in it may hold only the keys fleetd writes for a
  recipe's job, each once: its own `Label`; a `UserName` and the same `GroupName` that keep the
  recipe account rule (`fleet-<recipe>` or `fleet-<recipe>-<name>`, at most 32 characters) and
  that `id` resolves to a user and group of that name with a uid and gid from 400 to 499;
  `ProgramArguments` that start with `/usr/bin/sandbox-exec -p` and the exact service profile,
  followed by a clean absolute program path under `/opt/fleet/<recipe>/` and not in its `data`
  directory (the rule a recipe's `exec` keeps, so a second `-p`, a `-f` or a relative path is
  refused); and environment names that are upper-case letters, digits and `_`, do not start with
  `DYLD_`, and keep the recipe rule. Anything else is refused with a fixed word (`bad_unit`,
  `own_label`, `no_plist`, `plist_symlink`, `plist_not_regular`, `plist_owner`, `plist_mode`,
  `plist_size`, `plist_parse`, `plist_key`, `plist_label`, `plist_user`, `plist_program`,
  `plist_profile`, `plist_env`), and a recipe step fails with `loader_refused`.
- **No gap between check and load.** The loader never hands launchd the file it checked. It
  writes the property list again from what it parsed, into `/private/var/root/.fleetd-loader`,
  which the daemon profile keeps the daemon out of, and loads that copy. Whatever the daemon does
  to the file in `/Library/LaunchDaemons` meanwhile, launchd reads what was checked.
- **Already loaded.** A `load` of a label launchd already has answers success without reading or
  checking any file, whatever file that job came from: one loaded at boot from
  `/Library/LaunchDaemons` (below) stays as it is until it is unloaded.
- **Missing.** A Mac whose loader job is not installed (an install from before it, until the next
  upgrade) reports `loader_missing` in its facts' `errors`, and a recipe step that needs to load
  or unload a job fails with `loader_missing`.

**The check.** The daemon checks that its profile is in force by listing `/Users`, `/Volumes` and
`/private/var/root`. Each must fail with `EPERM`, which root gets only from the sandbox.

- The check runs at start, at each facts report, and for every apply, once the apply lock is held
  and before each step.
- While it fails, the facts carry a `sandbox_` error word, the daemon does not offer
  `recipe.apply`, and an apply stops with `unsupported`.
- The daemon itself never names a path under `/Users`, `/Volumes` or a home folder.
- When a recipe is checked, paths outside `/opt/fleet/<recipe>/` and the recipe's own plists in
  `/Library/LaunchDaemons` are refused. So are `DYLD_*` environment names, which would have dyld
  load code the recipe did not sign into the service.

**Weaker than Linux.** This is much weaker than the Linux sandbox, and recipes for macOS should be
signed with that in mind:

- **It is a denylist, not an allowlist.** Everything else is readable, and writable as far as file
  modes allow: all of `/etc`, `/Library`, `/Applications` and `/private/var`, files other users
  leave in `/private/tmp`, and, for the root daemon, other daemons' state and the keychains in
  `/Library/Keychains`. There is no `ProtectSystem`; System Integrity Protection still keeps the
  sealed system volume read-only.
- **Metadata is not denied.** `file-read-metadata` is allowed, so a process can still learn
  whether a path it guesses under the denied directories exists, and its size, times and owner.
  It cannot list those directories or read anything in them.
- **`/private/var/folders` is not denied.** Each user's temporary and cache folders are there; the
  system tools the daemon runs and the frameworks a service links use their own, and each user's
  is mode 0700, so a service account cannot read another's.
- **No privilege is dropped.** There is no capability bounding set, no `NoNewPrivileges`, no
  seccomp filter and no private `/tmp` or devices. The daemon is full root apart from its profile.
- **The network is not limited at all.** A service can reach network shares, other machines and
  anything listening on the machine directly, without `/Volumes`. A recipe unit's `network` must
  be omitted or empty on macOS, since there is no `loopback` limit to give it.
- **Local services are reachable.** Other daemons' XPC services and local sockets are not limited,
  so a daemon on the machine that runs work on request, or serves people's files, is reachable
  from a service, as it would be from any local account.
- **The check is partial.** It proves only that reads of `/Users`, `/Volumes` and
  `/private/var/root` are refused, not every rule of either profile. The service profile's extra
  rules are proved by the tests, not checked at run time.
- **The daemon can still escape at the next boot.** Code execution in the daemon is root on the
  machine, and can write anywhere the profile does not deny. It cannot load a job itself, the
  loader loads only a recipe's job under the service profile, and the scheduled-job files above
  are denied, but `/Library/LaunchDaemons` and `/Library/LaunchAgents` are not, so it can write
  any plist there, including its own and the loader's. At the next boot launchd loads the files
  there, not the loader's checked copies: such a job runs outside any profile as whatever user
  it names, and a changed loader plist can point the loader at another program or drop its
  arguments. The loader's binary cannot be changed, being in root's home folder, but its plist
  can. The daemon can also write the program directory and `current`, so it can change the
  build its own plist runs. Nothing it writes there is loaded outside its profile until that
  boot. The profile denies only what is listed above; anything else that a root process can
  have run outside it (a login hook, a kernel or system extension, an installer package) is not
  denied by name, and is limited only by System Integrity Protection and by what macOS asks a
  person to approve. Denying the files is not denying the services that write them: the daemon
  can still ask `authd` to change the authorization database (`security authorizationdb write`
  talks to it over XPC, and `authd` writes `auth.db` itself). Other directories a person's or
  root's `PATH` may name stay writable: anything a shell startup file in a home folder adds, and
  any other directory a file in `/private/etc/paths.d` names. So do the apps in
  `/Applications`. As on Linux, the control is the owner signature.
- **Not yet proved on a real Mac.** The CI runner checks the profile rules above, but these
  are untested outside it: that launchd honours the loader's `StartInterval` and `RunAtLoad`
  next to `QueueDirectories`, how `launchctl kickstart -k` behaves while a daemon is stopping,
  the root home paths under the real sandbox, and a whole update from staging to commit.
- **The loader reads printable ASCII only.** A recipe environment value or argument with any
  other character is refused with `plist_parse` when its job is loaded.
- **`sandbox-exec` is deprecated.** Apple marks it deprecated, though it ships with every
  supported macOS today. If a release drops it, the daemon does not start and applies nothing.
- **Durability is a full sync.** On macOS `fsync` does not empty the drive's cache, so recipe file
  writes use `F_FULLFSYNC` (Go's `File.Sync`, and the directory syncs after each rename) to last
  through a power cut.

## Install

Get the binary for your system from a release (see [Releases](#releases), or build it with
`scripts/release-build.sh`), make an enrollment code in Fleet, and run as root:

```sh
sudo ./fleetd install < code.txt
```

`fleetd install` copies itself to a fixed path, writes the policy, enrolls with the code read
from stdin (typed at a terminal, it is not shown), prints the machine key fingerprint to compare
in Fleet, and starts the service (a systemd unit, or the launchd daemon
`xyz.privatehosting.fleetd`, after the loader job `xyz.privatehosting.fleetd-loader`). It makes the recipe roots (root's, 755: `/etc/fleet` and `/opt/fleet`
on Linux, `/opt/fleet` on macOS) and enrolls as root on both. On macOS it writes the plist
root:wheel 0644 to `/Library/LaunchDaemons`, the loader's first and then the daemon's, makes the
loader's copy of the binary in `/private/var/root/.fleetd-loader` (refusing a root home folder
that is missing, a link or writable by others), the loader's queue `/var/db/fleetd-loader`
(root's, 0700), and for each job runs `launchctl bootout` (which fails harmlessly
when nothing is loaded), `enable` and `bootstrap system`, and asks `launchctl print` whether the
job runs; `--sandbox` is for Linux only. It succeeds only once the service is running. If it stops before
enrollment finishes, running it again carries on. It refuses a code on a machine that is already
enrolled, or that Fleet removed: run `fleetd uninstall` first, then install with a new code.

### Upgrade on macOS

Run install again with no code, as on Linux. It keeps the machine key, the enrollment and the
policy, and turns an install of an older release, which ran the daemon as `_fleetd`, into the
root daemon. In order:

1. Everything that could stop the move of `/var/db/fleetd` is checked, as on Linux, before
   anything changes.
2. `launchctl bootout` unloads the old job (a failure, such as nothing loaded, is carried on
   from).
3. The binary is installed as a new build (see [docs/updates.md](docs/updates.md); the old
   `/usr/local/libexec/fleetd/fleetd` is removed only after step 5), the updater's state moves
   from `/var/db/fleetd-update` to `/private/var/root/.fleetd-update` (what was in the old
   directory is not kept), the loader's copy is replaced, `/opt/fleet` is made, the state
   directory is moved to root as on Linux, the update exchange `/var/db/fleetd/update` is made,
   and the log file is given back to root.
4. The enrollment is read again as root.
5. Only then are the loader's plist and queue written and the loader loaded (an install from
   before the loader gets it here), then the new daemon plist, with no `UserName`, followed by
   its newsyslog file, and the daemon is booted out, enabled and bootstrapped again. If the
   loader's bootstrap fails, the daemon is not loaded; install run again loads both.

An upgrade killed at any point loads nothing new. The old plist, still in place until step 5,
would start the new binary as `_fleetd` at the next boot; that binary exits at once with status
0 when it is not root, and launchd does not restart a job that exits 0, so no daemon runs until
install is run again, which finishes from where it stopped. The marker
`/etc/fleetd/created-user` an older install wrote is kept, so `fleetd uninstall` still removes the
`_fleetd` user and group that install made, and only those: a `_fleetd` the marker does not name
is left in place.

### Upgrade on Linux

Run install again with no code to upgrade an enrolled Linux machine:

```sh
sudo ./fleetd install < /dev/null
```

It keeps the machine key, the enrollment and the policy (and so the mounts and services it
reports on; `--mount` and `--service` are refused), stops the daemon, installs the binary as a new
build (see [docs/updates.md](docs/updates.md)), writes the new unit and the update job's units and
starts them. An install from before builds had its binary at `/usr/lib/fleetd/fleetd`; that file
is removed only once systemd has the unit that runs `current`, so an upgrade that fails before
then leaves the old daemon its binary. Older releases ran the Linux daemon as the user `fleetd` and
left `/var/lib/fleetd` to it; the upgrade moves that directory to root in place, so the machine
stays the same one in Fleet:

- Nothing is followed: the directory must be a real directory, and every entry a regular file
  with a name the daemon writes (`machine.key`, `pending.key`, `state.json`, or a temporary file
  of an interrupted write), except `models/`, the model staging folder, which must be a real
  directory owned by root with mode 700 (install leaves its contents alone). Each file must be
  owned by root or by `fleetd`; `recipes.json`, `recipes.lock`, `models.json` and `models.lock`
  must already be root's. Anything else stops the upgrade before the daemon is
  stopped or anything is changed, naming the entry.
- The directory is then given to root and closed (700), so `fleetd` can change nothing in it,
  and checked again. Each file not yet root's is copied to a new root-owned 0600 file that is
  renamed over it, so a descriptor or hard link the old user kept reaches only the old copy.
- Each step is safe to repeat. An upgrade killed part way leaves the enrollment whole and the
  daemon stopped (the new root daemon refuses files root does not own), until install is run
  again, which finishes the move.
- The user `fleetd` and `/etc/sysusers.d/fleetd.conf` are left in place; `uninstall` removes the
  sysusers file and names the user, which it never deletes. Remove it with `userdel fleetd` once
  nothing else uses it. If that account may have been used by someone else, do not upgrade:
  uninstall, then install with a new code, which makes a new machine key.

Any directory missing on the way to those paths (such as `/usr/local/libexec` on a new Mac) is
made root-owned and mode 755 whatever the umask, and listed in `/etc/fleetd/created-dirs`. A
directory that is already there is left as it is: install stops, naming it, if it is not owned by
root, or can be written by another user. The one
exception is a directory an earlier fleetd install left at 700 with nothing under it, all the way
down, but fleetd's own entries, which is opened to 755. Links are followed one name at a
time, as the kernel does, at most 32 deep: every link met, however deep, must be root's, and every
directory a name is read from on the way must be root's, not writable by others, and passable.
Only mode bits are read: extended ACLs on macOS parent directories are not inspected. On macOS
the state directory and its files have any ACL removed (`chmod -N`, run once the directory is
root's and closed, and its parents checked).

The binary installs itself instead of shipping as .deb, .pkg or AUR packages. One file then works
the same way on every supported system without assuming a package manager, and the paths, user,
unit and policy come from the same code that the tests check.

```
fleetd install [--mount PATH]... [--service NAME]... [--sandbox full|minimal] [--dry-run] < code
fleetd uninstall [--dry-run]
fleetd purge [--dry-run] [--keep-models] [--yes]   # as root: remove fleetd and everything its recipes made
fleetd fingerprint        # this machine's name and key fingerprint, to compare in Fleet
fleetd audio-resume       # macOS, as root: resume the audio daemon the daemon stopped
fleetd version
```

`--dry-run` prints every file and command without changing anything, and never prints the code.
`uninstall` stops the service and the update job and removes the builds, the update
state, the service file, policy, state and logs, the
directories listed in `created-dirs` that are empty by then (the recipe roots only if no recipe
left files there), and on macOS the loader job (unloaded after the daemon), its queue and
`/private/var/root/.fleetd-loader` with its binary and checked copies, and the user `_fleetd` if an older install created it. On macOS it first resumes the audio daemon if the daemon left it stopped
(see [docs/audio.md](docs/audio.md)). The machine stays listed in Fleet until it is removed there.

`purge` goes further than `uninstall`: it also stops and removes every recipe's units, files and
accounts, so the machine is left as it was before fleetd. It prints its plan, asks for the
machine's name unless `--yes` is given, never removes anything outside fleetd's own paths and the
recipe names, and leaves an Ollama it did not install. Fleet can ask for it with
`daemon.purge@1`. See [docs/purge.md](docs/purge.md).

| | Linux | macOS |
|---|---|---|
| Binary | `/usr/lib/fleetd/current/fleetd`, a link to `builds/<sha256>` (see [docs/updates.md](docs/updates.md)) | `/usr/local/libexec/fleetd/current/fleetd`, the same |
| Update job | `fleetd-update.service`, `.path` and `.timer`, binary `/usr/lib/fleetd/updater/fleetd`, state `/var/lib/fleetd-update`, exchange `/var/lib/fleetd/update` | the loader job, binary `/private/var/root/.fleetd-loader/fleetd`, state `/private/var/root/.fleetd-update`, exchange `/var/db/fleetd/update` |
| Service | `/etc/systemd/system/fleetd.service` | `/Library/LaunchDaemons/xyz.privatehosting.fleetd.plist` |
| Loader | none | `/Library/LaunchDaemons/xyz.privatehosting.fleetd-loader.plist`, binary `/private/var/root/.fleetd-loader/fleetd`, queue `/var/db/fleetd-loader` |
| Policy | `/etc/fleetd/policy.json` | `/etc/fleetd/policy.json` |
| State | `/var/lib/fleetd` | `/var/db/fleetd` |
| Log | the journal | `/var/log/fleetd/fleetd.log` (directory owned by root) |

## Supported systems

There is one binary per target, built with cgo off: linux/amd64, linux/arm64, darwin/arm64 and
darwin/amd64. Linux needs systemd. If it is absent, the installer stops and says so.

| System | Arch | Status |
|---|---|---|
| macOS 13 and later | arm64, amd64 | expected; builds and unit tests on macOS in CI, installer tested against a fake root |
| Ubuntu 22.04, 24.04 | amd64, arm64 | expected; installer tested against a fake root |
| Debian 12, 13 | amd64, arm64 | expected; installer tested against a fake root |
| Arch Linux | amd64 | expected; installer tested against a fake root |
| Other systemd Linux | amd64, arm64 | expected; recipes that make accounts need `useradd` |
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

### Owner key

`internal/recipe/owner_keys.pub` holds the owner's recipe-signing public key (Ed25519, public
half only), and is built into the binary. Builds from the commit that added it on verify every
recipe against that key and offer `recipe.apply` where the platform applies recipes; earlier
builds hold no key and refuse every recipe with `no_owner_key`. The key is read only at build
time: nothing at run time adds, replaces or removes it, so changing the key means a new build,
and machines keep the old key until they run that build.

If you build this repository for your own machines, the owner's key in the file means your build
applies only recipes the owner signed. Replace the key line with your own `ssh-ed25519` public key
(or remove it, to apply no recipe) and commit before building; `scripts/release-build.sh` builds
only a clean tree. Your binary then differs from the published one, so its hash is not the one
Fleet carries for that commit.

### Development mode

Development mode is for test machines. On a machine where it is on, the daemon takes recipes and
model lists that have no owner signature, or whose signature does not verify. Signing stays the
default, and every machine without the file below works exactly as before.

Only root turns it on, by creating an empty file:

```sh
sudo install -m 0644 -o root -g root /dev/null /etc/fleetd/development-mode   # on
sudo rm /etc/fleetd/development-mode                                          # off
```

The daemon never writes this file. It is not read from any flag or environment variable, and no
command from Fleet changes it. The file counts only if it is a regular file with one link, owned by
root and not writable by group or others, in directories that are owned by root and not writable by
anyone else. The daemon opens it without following a symbolic link and never reads its content.
Anything else leaves the mode off, and the daemon logs why at start. The file is checked again for
each recipe, each model fetch and each facts report, so removing it takes effect for the next
one. An apply already running when the file goes finishes under development mode: the file is
read once, when the apply starts. What unsigned recipes installed (files, accounts, units or
launchd jobs) stays after the mode is off; remove it with a signed recipe or by hand.
Uninstalling removes it with the rest of `/etc/fleetd`.

While the mode is on:

- The facts report `"development_mode": true`. The daemon logs one warning at start and one each
  time it takes a recipe or model list without a valid signature.
- Only the signature check is skipped. A build with no owner key still refuses every recipe. The
  recipe and model list grammar, class and platform checks, value types, path and name rules,
  allowed hosts, pinned sha256 hashes and sizes, size limits, loopback limits and the fixed action
  list all stay. The version, rollback and seq rules stay as well.
- A model list taken without a valid signature is used only while the mode stays on. Once the file
  is gone, that held list fails its check, so no model is created from it. The next fetch needs a
  signed list with a higher version.
- Versions and seqs reached in development mode stay after the mode is turned off. A signed recipe
  or model list with a lower version is then refused as a rollback. To go back to the signed
  documents, sign newer versions, or as root clear the daemon's recipe and model state.

The risk is plain: on a machine with this file, whoever controls the Fleet server, or a download
source a recipe or model list names, can install and run software as root on that machine. Use it
only on machines you would rebuild if that server were taken over.

Builds are not signed yet, so the daemon offers `daemon.update@1` only in development mode, and
the update job, on Linux `fleetd-update.service` and on macOS the loader job (see
[docs/updates.md](docs/updates.md)), takes an unsigned update request only in development mode.
Elsewhere upgrades go through `install.sh` with a pinned hash (see Upgrade on macOS and Upgrade
on Linux above). With the mode on, whoever controls the Fleet server can replace the daemon
with any build. On macOS the daemon's
profile denies it writing `/private/etc/fleetd`, so the daemon cannot turn development mode on
itself. Even with development mode on, an unsigned build is never made the loader's own copy:
until signatures exist, the loader's copy changes only by `install.sh` or `fleetd install`.

### Audio mitigation switch

The macOS daemon's audio daemon mitigation (see [docs/audio.md](docs/audio.md)) is on by default.
Root switches it off with a file beside the development mode file:

```sh
sudo install -m 0644 -o root -g root /dev/null /etc/fleetd/audio-mitigation-off   # off
sudo rm /etc/fleetd/audio-mitigation-off                                          # on
```

Any entry at that path switches it off, even one that would fail the development mode file's
checks, and a stop the daemon holds is resumed within 10 seconds. The daemon never writes it.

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
