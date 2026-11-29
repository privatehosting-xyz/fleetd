# Updates

fleetd replaces its own binary through one package, `internal/updater`. `fleetd install` uses it
to put a build in place, and on Linux the update job (`fleetd apply-update`, run by systemd)
uses it to carry out an update the daemon asks for, and to put the previous build back when the
new one does not come up.

Nothing in fleetd asks for an update yet: the daemon does not download builds and Fleet sends no
update action. Until signed builds exist, the update job takes a request only in development mode
(see Development mode in the README). This page is what is in place for those to build on.

## Builds

The program directory (`/usr/lib/fleetd` on Linux, `/usr/local/libexec/fleetd` on macOS) holds:

| Name | What it is |
|---|---|
| `builds/<sha256>/fleetd` | one directory per build, named by the binary's SHA-256; `builds` is root's, 0700 |
| `current` | a symbolic link to `builds/<sha256>`, the build the service manager runs |
| `updater/fleetd` | Linux: the update job's own copy, the last build that came up (0700) |
| `sys` | Linux: the empty `/sys` skeleton of the sandbox |

The unit runs `/usr/lib/fleetd/current/fleetd` and the plist `/usr/local/libexec/fleetd/current/fleetd`.
A build is copied in and checked against its hash before it is linked, and a change of build is
the atomic rename of a new link over `current`, so at any instant `current` names a whole,
checked build. Rolling back is pointing `current` back. At most two builds are kept: before a new
build is copied in, every build but the one `current` names is removed, and once an update is
committed or rolled back only the build `current` then names is kept (a rolled-back build is
removed). A run killed at any of these steps leaves a build that the next run removes, so a
daemon that keeps asking for builds that fail cannot fill the disk with them.

The update directory (`/var/lib/fleetd-update` on Linux, `/var/db/fleetd-update` on macOS, root's,
0700) holds the updater's own state: the marker of an update in progress, the last committed
sequence and the builds that were rolled back, and the lock every run and `fleetd install` take.
The daemon's sandbox on Linux does not have it.

The exchange directory, `update` in the daemon's state directory (`/var/lib/fleetd/update`, Linux
only), is the one place the daemon and the update job share:

| Name | Written by | What it is |
|---|---|---|
| `request` | daemon | a manifest (platform, SHA-256, size, sequence, commit, expiry, signature) and `force` |
| `staging` | daemon | the binary the request names |
| `confirmed` | daemon | `confirmed <sha256>`: the daemon running that build reached Fleet |
| `result` | update job | the last outcome, which the daemon logs at start |

## The update job (Linux)

`fleetd install` writes three units next to `fleetd.service`:

- `fleetd-update.service`, a oneshot running `/usr/lib/fleetd/updater/fleetd apply-update`. It
  runs as root but has no capabilities (`CapabilityBoundingSet=` empty), no network
  (`PrivateNetwork=yes`, `IPAddressDeny=any`, only `AF_UNIX` sockets) and can write only the
  program directory, the update directory and the daemon's state directory. The exchange
  directory itself is not named: systemd follows links in those paths, and the daemon could
  replace the exchange with a link to widen what the job may write. The state directory is
  root's and sits in a directory the daemon cannot write, and the job opens the exchange inside
  it without following a link. It reaches systemd through
  its private socket to restart the daemon. Its sandbox drop-in is
  `fleetd-update.service.d/zzzz-fleetd-sandbox.conf`, which resets every setting first, as the
  daemon's does.
- `fleetd-update.path`, which starts the job when `request` or `confirmed` appears.
- `fleetd-update.timer`, which starts it a minute after boot and every minute after that, so a
  deadline passes even when nothing else happens.

`fleetd.service` has `OnFailure=fleetd-update.service`, so a daemon systemd gives up on starts the
job at once.

The job runs from its own copy so that a bad build in `current` cannot break the thing that rolls
it back. The copy is replaced only by a build that has come up and confirmed.

Each run, under the lock:

1. Opens the exchange. If it cannot (a link, a file, the wrong owner or mode), the run still does
   step 2 without a confirmation, so a pending update rolls back at the deadline or when the
   daemon fails, and the run reports the error after.
2. Removes the temporary files and half-copied builds a killed run left.
3. Moves a pending update on. If the new build confirmed, the update is committed: the sequence
   is recorded and the job's own copy is replaced. If the deadline (15 minutes) has passed, or
   systemd reports the daemon failed, `current` is pointed back, the daemon restarted and the
   build refused until a request forces it.
4. Removes a confirmation that is not the pending build's own (the daemon's ordinary start), so
   the path unit does not start the job again and again.
5. Carries out a request, if there is one, and always consumes it. The request is parsed
   strictly (unknown fields refused, 4 KiB at most); the manifest must be for this platform,
   unexpired, not a rollback, not below the recorded sequence, not a refused build unless
   forced, and, outside development mode, signed. The staged file is opened without following
   links and must be a regular file root owns of exactly the manifest's size; what is hashed is
   the copy in the root-only build directory, not the file the daemon can still change. The job
   then writes the marker, points `current` at the new build, restarts the daemon and writes
   `pending` as the result. A request that is refused gets `refused` and a fixed reason word,
   never text from the request. If pointing `current` or restarting the daemon fails once the
   marker is written, the result is `pending` with the reason `unfinished` or `restart_failed`,
   not a refusal: the update is in progress, and the next run restarts the daemon or rolls back.

Writing the result is best effort. A result the job cannot write (the exchange full, or a
directory in its place) does not stop a commit or rollback from finishing; the run reports the
error after.

The process may be killed at any instant: the marker is written before `current` changes, and
every run first finishes or undoes what the marker says.

The daemon, once its first session with Fleet is up, writes `confirmed` with the SHA-256 of the
binary it runs (`/proc/self/exe`).

## fleetd install

Install puts its binary in through the same package, under the same lock. A person installing a
build takes over from any pending update, whose marker it clears, and the build is no longer
refused. Install also replaces the update job's own copy with the build it installs. An older install, whose binary sat at `/usr/lib/fleetd/fleetd` or
`/usr/local/libexec/fleetd/fleetd`, gets the build layout on upgrade; the old binary is removed
only once systemd or launchd runs the unit or plist that names `current`, so an upgrade that
fails before then leaves the old daemon its binary, and running install again finishes it.
Uninstall stops and removes the update units, the program directory and the update directory.

## Limits

- No signatures yet. Outside development mode every request is refused (`unsigned`). In
  development mode a request is taken unsigned, and whoever controls the daemon (and so the
  Fleet server it talks to) can install any build. The confirmation is the daemon's word: a
  build that confirms is committed.
- Only a true failure rolls back early. A build that keeps restarting without systemd giving up,
  or that runs but never reaches Fleet, is rolled back at the deadline.
- The deadline is wall-clock time. A clock that jumps forward rolls back early; one that jumps
  back gives the build longer.
- A run that stops with an error before it consumes the request (the lock held more than two
  minutes, a damaged update directory) leaves the request, so the path unit starts the job again
  until the error clears.
- The daemon's own sandbox binds systemd's private socket (`/run/systemd/private`) so it can
  manage units, and through it a compromised daemon can already start unsandboxed root
  processes. The checks on the exchange, the staged file and the request are defence in depth
  against a daemon that is only partly compromised, not a boundary against one that is fully.
- A committed build becomes the update job's own copy, in development mode as well. An unsigned
  build that confirms is from then on the program that carries out updates and rollbacks.
- Between pointing `current` at the new build and restarting the daemon, any helper that runs
  `current/fleetd` (for example one the old daemon starts) already runs the new build.
- The path unit starts the job when `request` or `confirmed` exists. A job that keeps failing
  with a request left makes systemd start it again and again until the path unit hits its
  trigger limit and stops; it stays stopped until it is restarted or the machine reboots. The
  timer still runs the job every minute, so pending updates still commit or roll back. Files the
  daemon puts there can only make the job run more often.
- macOS has no update job yet: install uses the build layout, but nothing carries out a request
  or rolls back, and the daemon there is not kept from writing the program and update
  directories by a sandbox of the job's own.
- The units and sandbox are checked by tests against the text install writes; how systemd runs
  them is not tested in CI.
