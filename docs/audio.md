# Audio daemon mitigation (macOS)

On a Mac with no one signed in at the screen, the audio daemon `/usr/libexec/audiomxd` can spin
at high CPU indefinitely. The macOS daemon watches for that and, only then, stops that one
process with `SIGSTOP`. It resumes it with `SIGCONT` as soon as there is a reason to: someone
signs in, the mitigation is switched off, or the daemon exits. Nothing else is ever signalled,
no Apple file is changed, and System Integrity Protection and login settings are left alone.
Linux daemons do none of this.

## When it acts

The daemon checks once every 10 seconds (`audiomit.Interval`). It stops the audio daemon only
when all of these hold:

- The mitigation is on (see [Switching it off](#switching-it-off)).
- **The Mac is headless.** No one has a graphical session: `/dev/console` belongs to root, which
  it does while the login window shows, and no `loginwindow` runs as anyone but root. macOS runs
  one `loginwindow` as each signed-in person, including one that fast user switching keeps in
  the background while the login window shows; at the login window itself it runs as root. Only
  a process whose executable file is
  `/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow` counts. If the
  console or the process list cannot be read, the Mac is treated as not headless.
- **There is exactly one target.** It is a process whose executable file is
  `/usr/libexec/audiomxd`, that runs as a system account (see below), whose parent is launchd
  (pid 1), and whose pid is not 1. Anything else is ignored: it is never signalled and does not
  count toward `ambiguous`. With two or more targets the daemon does nothing (`ambiguous`).

  The path is the path of the file the process runs, which the kernel builds from the file
  itself (`proc_info` with `PROC_PIDPATHINFO`, what `proc_pidpath` uses), and which the process
  cannot change. It is not the executable path among the process's arguments
  (`kern.procargs2`): that lives on the process's own stack, and any process may write over it.
  `/usr/libexec` is on the sealed system volume, so no other file has that path.

  A person can still run that very file, or have launchd become the parent of a copy, but only
  under their own user id. So the target must also run as a system account: its real, effective
  and saved user ids must be the same and below 500 (`audiomit.FirstLoginUID`), the first id
  macOS gives a person's account, and only root can start a process under such an id. Which
  account the real audio daemon runs as (root, or `_coreaudiod`, 202) is not pinned, since only a
  real Mac can show it; any system account is accepted.
- **It is hot.** Its CPU time (user and system, read with the `proc_info` system call and
  converted from timebase ticks with `hw.tbfrequency`; no program is run) rose by at least 30% of one core
  (`audiomit.Threshold`) over each of 3 consecutive samples (`audiomit.Samples`). The first
  sample after start, after the audio daemon restarts, or after its CPU time goes down is only a
  base. A sample taken less than half an interval after the last one is not counted.

These numbers are constants in the code. Nothing from Fleet, the policy or the environment
changes them.

## How a stop is made

1. The daemon takes the record's lock and checks that the record has room (at most 8 entries).
2. It looks the process up again, and checks that it is still the target and is not already
   stopped.
3. It writes the stop to the record and syncs it to disk (see [The record](#the-record)). If
   the write fails, it sends nothing.
4. It looks the process up once more. If the pid now names another process (another start time
   or path), it removes the entry and sends nothing (`pid_reused`).
5. It sends `SIGSTOP` to that pid. If the kernel refuses, it removes the entry
   (`signal_failed`).

A process is identified by its pid and its start time (microseconds, from the kernel's process
table). Every check before a signal compares both, plus the executable file's path, so a pid
that has been reused by another process is never signalled.

## When it resumes

At every check, a stop the daemon made is resumed when:

- someone is signed in at the screen (`gui_user`), or the console cannot be read
  (`console_unknown`);
- the mitigation is switched off (`disabled`).

It is also resumed when the daemon exits (`shutdown`), and at the next daemon start
(`startup`). The daemon waits up to 10 seconds, as it exits, for this.

Resuming checks the process first. If it is gone, the entry is forgotten (`target_gone`). If the
pid now names another process, the entry is forgotten and nothing is sent (`pid_reused`).
Otherwise the daemon sends `SIGCONT` and then removes the entry. If the kernel refuses
`SIGCONT`, or the process cannot be read, the entry stays and the state is `stopped` with reason
`resume_failed`. It is tried again at the next check.

If someone else resumes the process while the daemon holds it stopped, the daemon sends
`SIGCONT` too (to be sure), removes the entry and leaves that instance alone from then on
(`resumed_elsewhere`). If it finds the target already stopped without a record, it does not
touch it (`stopped_elsewhere`).

## Resuming by hand

```sh
sudo fleetd audio-resume
```

This resumes every stop in the record, prints one line for each, and spares that instance of the
audio daemon. The daemon then does not stop it again (`resumed_by_hand`) until it restarts under
a new pid or start time. The command exits 1 if a stop could not be resumed, or if the daemon
holds the record's lock for more than 30 seconds. It refuses to run if it is not root or not on
macOS.

`fleetd uninstall` does the same, without sparing, once both launchd jobs are booted out and
before the state directory is removed. If it fails, uninstall reports it and goes on: the audio
daemon then stays stopped until it is sent `SIGCONT` or the Mac restarts.

## Switching it off

The mitigation is **on by default**. On a headless Mac the audio daemon's loop can take a core
for as long as the machine runs, which is what an inference machine does. A stop affects sound
only, and is undone when someone signs in at the screen. To switch it off, root creates a file:

```sh
sudo install -m 0644 -o root -g root /dev/null /etc/fleetd/audio-mitigation-off   # off
sudo rm /etc/fleetd/audio-mitigation-off                                          # on
```

Unlike the development mode file, any entry at that path switches the mitigation off, even one
that fails the ownership and mode checks: a doubt ends in the daemon stopping nothing. The file
is read at every check, so switching off resumes a stop within 10 seconds. The daemon cannot
write `/etc/fleetd` (its sandbox denies it), and no command from Fleet changes the switch.

## The record

The record is `audio-stops.json` in the state directory (`/var/db/fleetd`), mode 0600. It holds
the stops the daemon made (pid, start time, when), the instances resumed by hand or elsewhere
(spared), and the last action. It is replaced atomically: written to a temporary file, synced,
renamed, and the directory synced. `audio-stops.lock`, beside it, is locked with `flock` while
the record is read and written, by the daemon and by `fleetd audio-resume`. The kernel releases
the lock when its holder dies.

The stop is written before `SIGSTOP` is sent, and an entry is removed only after `SIGCONT` is
sent or the process is found gone or replaced. So if the daemon is killed at any point, the
record holds every stop it may have made, and the next start resumes them:

| Killed | Left behind | At the next start |
|---|---|---|
| after the record is written, before `SIGSTOP` | an entry, a running process | `SIGCONT` to a running process (no effect), entry removed |
| after `SIGSTOP` | an entry, a stopped process | `SIGCONT`, entry removed |
| after `SIGCONT`, before the entry is removed | an entry, a running process | `SIGCONT` again (no effect), entry removed |

A record that cannot be read or parsed is not overwritten, and the daemon stops nothing while it
is so; it reports `record_unreadable`. A stop it made may be in that record, so each occasion
that resumes (someone signs in, switching off, daemon shutdown and start, `fleetd audio-resume`
and `fleetd uninstall`) still sends `SIGCONT` to the target if it is stopped: a process that
passes every check above, looked up again just before the signal. Without the record a stop the
daemon made cannot be told from one someone else made, but `SIGCONT` is harmless either way.
While the record stays unreadable and someone is signed in or the mitigation is off, that
repeats at every check, so a stop someone else makes of the audio daemon is undone within 10
seconds. `fleetd audio-resume` prints that the record cannot be read, resumes the target, and
exits 0 unless the process list cannot be read or `SIGCONT` is refused; the record is left as it
is. Removing the file as root clears it.

Rolling back to a build without this mitigation leaves the record unread. A process a newer
build stopped then stays stopped until `fleetd audio-resume` from a newer build, `kill -CONT`,
or a restart.

## What the facts report

The macOS facts carry `audio_mitigation`:

| Field | Meaning |
|---|---|
| `enabled` | false while the switch file is there |
| `headless` | whether no one is signed in at the screen; absent when the console could not be read |
| `state` | `idle` (nothing to watch or not allowed to act), `watching` (sampling a target) or `stopped` (holding a stop) |
| `reason` | why it is in that state: `disabled`, `gui_user`, `console_unknown`, `no_target`, `ambiguous`, `stopped_elsewhere`, `resumed_by_hand`, `cpu_high`, `startup`, `shutdown`, `record_unreadable`, `record_failed`, `locked`, `signal_failed`, `resume_failed`, `pid_reused`, `full`, ... |
| `last_action`, `last_action_ms`, `last_reason` | the last `stop`, `resume` or `forget`, when (Unix milliseconds) and why |

Every value is a fixed word, never error text. Each change of state is also logged as one line
with `event=audio_mitigation`.

## The sandbox

The daemon runs under its Seatbelt profile, which allows signals and reading the process table
(`(allow default)` with only file denies; see The macOS sandbox in the README). No allowance was
added and the loader job is not used. `ps` is not used either: it is set-user-id, and the
sandbox refuses to run it. The macOS tests run the process checks, the CPU time reading and both
signals under the daemon's profile, on a `sleep` the test starts itself, and check the CPU time
of the test's own process against `getrusage`. They also start a copy of the test binary named
`audiomxd` that writes `/usr/libexec/audiomxd` over the executable path among its own arguments,
check that `kern.procargs2` then shows the false path, and that the lookup still gives the
copy's real path and user id and never takes it for the target, even with launchd as its parent.

## What only a real Mac can show

The CI runner is not headless in the same way, and runs no looping audio daemon. These are
untested outside a real Mac:

- that the audio daemon is at `/usr/libexec/audiomxd` with launchd as its parent, running as a
  system account, on every supported macOS, and that it tolerates being stopped and resumed;
- that `/dev/console` belongs to root at the login window and to the user once signed in, and
  that a session fast user switching keeps in the background has a `loginwindow` running as its
  user. Root signed in at the screen has a console and a `loginwindow` that belong to root, so
  that Mac counts as headless;
- that the threshold catches the loop and not ordinary audio work.
