# Purge

`fleetd purge` takes fleetd off a machine, together with everything fleetd and its recipes put
there. Afterwards the machine is as it was before fleetd was installed. It differs from
`fleetd uninstall`, which removes the daemon and leaves the recipes' units, files and accounts in
place.

```
sudo fleetd purge --dry-run          # print the plan and change nothing
sudo fleetd purge                    # print the plan, ask for the machine's name, then purge
sudo fleetd purge --yes              # do not ask
sudo fleetd purge --keep-models      # keep each recipe's model files
```

Files kept with `--keep-models` keep the uids and gids of the accounts purge deleted, so they
belong to a number no account has until something reuses it.

The binary is at `/usr/lib/fleetd/current/fleetd` on Linux and
`/usr/local/libexec/fleetd/current/fleetd` on macOS. Fleet can also ask for a purge with the
`daemon.purge@1` action ([below](#daemonpurge1)).

Purge runs as root only, and that includes `--dry-run`, because the plan reads root's files.

1. It prints the whole plan.
2. Unless `--yes` is given, it asks for the machine's name. That is the name the machine enrolled
   with, or its host name up to the first dot if there is no enrollment to read.
3. If the name typed is anything else, nothing is changed.
4. It runs every step, whatever failed before it, and ends with a report:
   - done
   - already gone
   - kept
   - left alone (not fleetd's)
   - refused (ledger entries outside what fleetd installs)
   - failed

   It exits 1 if anything failed.

## What it removes

Purge removes only what fleetd itself would make: the layout's own paths, and the names recipes
are held to (`fleet-<recipe>[-suffix]` accounts and units, `xyz.privatehosting.fleet-<recipe>`
launchd jobs, `<root>/<recipe>/...` under the recipe roots). It finds them on the machine.

### Linux

The steps run in this order.

1. **Stop.**
   1. `systemctl disable --now` the update job's `.path` and `.timer`, so nothing starts the
      daemon again.
   2. Disable `fleetd.service`.
   3. Stop `fleetd-update.service` and `fleetd-snapshot.service`.
   4. Disable each recipe unit.
2. **Remove the units.** That is:
   - `/etc/systemd/system/fleetd.service`
   - `fleetd-update.service`, `.path` and `.timer`
   - the sandbox drop-ins, with each drop-in directory if it is empty
   - the links `systemctl enable` made to the recipes' units, in `/etc/systemd/system` and its
     `.wants` and `.requires` directories

   A link is removed only if it is named `fleet-*.service` and points to
   `/etc/fleet/<recipe>/units/<name>`, or to the unit's own link when fleetd installed that unit
   (its unit file is under `/etc/fleet/<recipe>/units/`, or the ledger names it). A `fleet-*`
   file that is not such a link is left, and so is a link to a unit nothing recorded: purge does
   not stop that unit either. The `.wants` directories are systemd's, and stay.
3. **Reload and check.** It runs `systemctl daemon-reload`, then checks that none of those units
   still runs. One that does is a failure.
4. **Recipe files.** For each root `/etc/fleet`, `/opt/fleet` and `/var/lib/fleet`, it removes
   each `<root>/<recipe>` whose name is a valid recipe name. Anything else in a root is left. The
   root itself goes with `rmdir`, so only if it is empty.
5. **The daemon's own files.** That is `/run/fleetd`, `/var/lib/fleetd-update` and
   `/etc/sysusers.d/fleetd.conf`.
6. **Accounts.**
   - A `fleet-<recipe>[-suffix]` account is deleted (`userdel`, then `groupdel` if the group is
     still there) only if all of these hold:
     - its uid is 1-999 and its gid is above 0;
     - its shell is nologin or false;
     - its group has its own name and holds no other account;
     - it is in no other group;
     - its home is under `/opt/fleet/<recipe>` or `/var/lib/fleet/<recipe>`.

     Anything else is left and reported.
   - The `fleetd` user of older installs goes only if it passes the same checks and its home is
     `/var/lib/fleetd`.
7. **Last.** The steps are:
   1. Remove `/var/lib/fleetd` (enrollment, machine key, ledger).
   2. Remove `/usr/lib/fleetd` (the binary).
   3. `rmdir` the directories install made that are empty by then.
   4. Remove `/etc/fleetd`, which holds the list of those directories.
   5. `rmdir` the made directories that `/etc/fleetd` was in.

### macOS

The steps run in this order.

1. **Boot out.** It runs `launchctl bootout` for:
   1. the daemon (`xyz.privatehosting.fleetd`);
   2. each recipe job (`xyz.privatehosting.fleet-*`, checked as the loader checks them);
   3. the loader (`xyz.privatehosting.fleetd-loader`).
2. **Audio.** It resumes the audio daemon if the daemon left it stopped (see [audio.md](audio.md)).
3. **Check.** It checks that launchd has none of those jobs any more.
4. **Remove the jobs.** That is:
   - the recipes' property lists in `/Library/LaunchDaemons`
   - the daemon's and the loader's property lists
   - the loader queue `/var/db/fleetd-loader`
   - `/private/var/root/.fleetd-loader`
5. **Recipe files.** Each `/opt/fleet/<recipe>`, then `/opt/fleet` if it is empty.
6. **Update state and log rotation.** That is `/private/var/db/fleetd-update`,
   `/private/var/root/.fleetd-update` and `/etc/newsyslog.d/fleetd.conf`.
7. **Accounts.**
   - A `fleet-<recipe>[-suffix]` account is deleted with `dscl . -delete` only if all of these
     hold:
     - its uid is 400-499;
     - its primary group id equals its uid;
     - its shell is nologin or false;
     - its home is under `/opt/fleet/<recipe>`.
   - Its group is deleted only if its PrimaryGroupID is the same.
   - `_fleetd` is deleted only if an older install recorded that it created it.
8. **Last.** It removes `/var/log/fleetd`, then the same final steps as on Linux, with
   `/var/db/fleetd`, `/usr/local/libexec/fleetd` and `/etc/fleetd`.

When the loader runs the purge for `daemon.purge`, the loader's own job comes last of all instead:

1. its property list
2. its copies
3. its queue
4. its bootout, which ends the run

### What it leaves

- **An Ollama fleetd did not install.** Purge never touches one, and its report names what it saw:
  - on Linux, `/usr/local/bin/ollama`, `/usr/bin/ollama`, `/usr/local/lib/ollama`,
    `/usr/share/ollama` and `ollama.service`;
  - on macOS, `Ollama.app` and the Homebrew paths.

  An Ollama a recipe installed lives under `/opt/fleet/<recipe>`, and goes with it.
- **The journal** (Linux) still holds the daemon's past log lines.
- **Directories install did not make**, such as `/usr/local/libexec` or `/var/lib`.
- **systemd's `.wants` directories.**
- **On macOS, launchd's disabled-job overrides** for the labels, if anything ever disabled them.
- **With `--keep-models`, `/opt/fleet/<recipe>/data/models`.** The directories on the way to it
  are kept too, and everything else beside them goes. The kept files are still owned by the uids
  of the accounts purge deleted. A later install with a recipe that makes the same account may
  get a different uid, and must then take the files over.

## The ledger

Install, and each recipe step before it makes anything, record what they make in a ledger:
`<state>/ledger.json`, root's, 0600, written atomically under a lock. It holds three kinds of
entry:

- accounts
- units (on macOS, the unit a launchd job is named from)
- paths

The ledger is a list of **hints**, never an authority:

- Each unit entry must be a name the loader accepts as a recipe unit.
- Each account entry must be a name a recipe could give.
- Each path entry must be at or under one of the layout's own paths or a recipe's directory.

Any other entry is refused, reported and not removed. A ledger someone wrote by hand therefore
cannot widen what purge removes.

The ledger adds what a scan of the machine cannot see, such as a unit whose file is already gone,
which purge still stops. A ledger that does not read (it is too large, it is not a regular file, or
it does not parse) is reported, and purge goes on from what it finds.

Install records its own paths at each install and upgrade, and a recipe step records before it
runs. A recipe step whose entries cannot be recorded fails, so that nothing is made without being
written down. A broken ledger therefore stops recipes until it is fixed. It can simply be removed:
purge still finds everything by scanning.

### Installs from before the ledger

Purge does not need the ledger. What it removes is found on the machine, by the fixed layout and
the recipe naming rules, so an install from before the ledger is purged just as fully. The next
`fleetd install` (upgrade) writes the ledger's install entries.

## Crash and resume

Each step can be run again: removing what is gone is "already gone", and stopping what is stopped
does nothing. A purge cut off part way, by a crash, a power cut or a step that failed, is finished
by running `fleetd purge` again. It plans afresh from what is left.

The order keeps what a second run needs until last:

- The accounts go before the state that holds the ledger.
- The policy directory, which holds the list of directories install made, goes after those
  directories.

On Linux the binary is removed before the policy directory. If a purge is cut off after the binary
went, the binary is gone, so finish the purge from another copy of fleetd.

A purge Fleet started on macOS is a request in the loader's queue. If the loader is killed, launchd
starts it again for that request. A queued purge also survives a restart of the daemon: the
daemon's sweep of the queue leaves a purge request alone, and only a newer purge request replaces
it. A purge Fleet started on Linux runs in the transient unit
`fleetd-purge.service`, and nothing restarts it after a reboot. Run `fleetd purge` by hand to
finish it.

## daemon.purge@1

Fleet asks for a purge with `daemon.purge@1`. The daemon lists it in its hello only when all of
these hold:

- it runs as root;
- on Linux, its installed binary is there;
- on macOS, the loader is installed;
- it has a valid enrolled name.

The command is signed and checked like every other command that changes the machine. It carries
no seq.

### Arguments

```json
{"confirm": "worker0", "keep_models": false}
```

| Field | Type | Meaning |
|---|---|---|
| `confirm` | string, required | The machine's name as it enrolled, echoed back. It must equal the daemon's enrolled name exactly. A purge sent to the wrong machine is refused. |
| `keep_models` | bool, optional | Keep each recipe's model files (`--keep-models`). |

Unknown fields are refused.

### Result

The daemon answers **before** it starts the purge, since the purge stops the daemon. On success:

```json
{"started": true, "keep_models": false}
```

That says only that the purge was started, in a job outside the daemon:

- on Linux, `systemd-run --no-block --unit=fleetd-purge.service ... fleetd purge --yes [--keep-models]`;
- on macOS, the loader's `purge` or `purge-keep-models` operation.

Fleet sees the purge done when the machine does not come back. What it removed is in that job's
log on the machine: the journal for `fleetd-purge.service` on Linux. On macOS it is in the
loader's log, which the purge itself removes with `/var/log/fleetd`.

If the job could not be started, the daemon logs it and takes commands again. In that case Fleet
sees the machine stay connected.

### Refusals

| Code | Message | Meaning |
|---|---|---|
| `bad_args` | `bad_args` | The args are malformed, or `confirm` is not this machine's name. |
| `busy` | `busy` | An update, a recipe apply or a model action is running. Nothing changed; send it again once that is done. |
| `busy` | `purging` | A purge has already started. |

Once a purge has been accepted, the daemon refuses with `busy`/`purging` every `recipe.apply`,
`model.fetch`, `model.remove` and `daemon.update` that follows. Read-only actions still answer.

## Risks

- **A compromised Fleet server can purge a machine.** The command is signed by the server's
  identity key, and the confirm word stops a mistake, not an attacker who knows the name. The
  damage is bounded by the fixed list above: fleetd and what its recipes made. It does not reach
  the machine's other data.
- **Anything a person puts in a recipe root goes too.** A directory under `/opt/fleet`,
  `/etc/fleet` or `/var/lib/fleet` with a valid recipe name is purged whether or not a recipe made
  it.
- **A link where purge expects a directory makes that step fail and be reported.** Purge never
  follows a link: it removes the link itself, and never what the link points to.
