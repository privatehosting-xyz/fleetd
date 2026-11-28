# Recipes

A recipe sets a machine up for its class: ordered steps, each one of a small fixed set of actions
compiled into the daemon. The owner writes and signs recipes. Fleet only chooses which signed
recipe to apply and supplies the values the recipe declares. A Fleet server that is not
trustworthy can therefore make the daemon do only what the owner signed, with values inside the
grammar the owner wrote.

Recipes are applied on Linux only, by the daemon, which runs there as root under a systemd
sandbox (see Privilege in the [README](../README.md)). The daemon offers the action only when it
also has an owner key built in. Builds of this repository have the owner's key from the commit
that added it on; a build with no owner key does not offer the action and refuses every apply with
`no_owner_key`, so a Fleet server can make it change nothing. On other systems, on Linux when the daemon is not root, and on Linux when
`/proc` does not show the full sandbox in force (the daemon was installed with
`--sandbox minimal`, started by hand or by an edited unit, a mount has appeared where none may
be, or `/proc` lists a process that is not the daemon's own, such as one in a container), the daemon does not offer the action and refuses it with `unsupported`. The sandbox is read
from `/proc` again for every apply, again once the apply lock is held and again before each
step; a step it fails before stops the apply as `failed` with `unsupported`. Each refusal comes before the daemon reads or writes any
state, spends any seq or looks at the recipe.

The sandbox shapes what a step can reach. The daemon sees only the system's programs and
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

Each step sets exactly the one field its action takes: `file`, `account`, `unit` or `name`.

A recipe may touch only what is named after it, so one signed recipe can never overwrite another's
files, accounts or units:

| Resource | Allowed |
| --- | --- |
| files | below `/etc/fleet/<recipe>/` or `/opt/fleet/<recipe>/` |
| accounts | `fleet-<recipe>` or `fleet-<recipe>-<suffix>`, at most 32 bytes |
| account homes | `/opt/fleet/<recipe>` or `/var/lib/fleet/<recipe>`, or below |
| units | `fleet-<recipe>.service` or `fleet-<recipe>-<suffix>.service` |
| unit programs | below `/opt/fleet/<recipe>/` |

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

## Values

Each declared value has a type and a grammar. Fleet must supply exactly the declared values, each
in its one canonical spelling, at most 253 bytes:

| Type | Parameter | Accepts |
| --- | --- | --- |
| `ipv4-in-cidr` | `cidr`, such as `192.0.2.0/24` | a dotted IPv4 address inside the range |
| `hostname-under-suffix` | `suffix`, such as `example.com` | a lower-case host name strictly below the suffix |
| `port` | none | 1 to 65535, no leading zero or sign |

Values go into file content only, never into paths, account or unit names, command lines or URLs.
Unit fields take no values at all. A `file.put` step names a template format:

- `none`: the content is written as it is; `{{` has no meaning.
- `conf`: each `{{name}}` is a slot for a declared value, which may hold only `A-Z a-z 0-9 . _ -`.
  A value that could end a line, start a comment, quote or expand is refused.
- `json`: each slot must sit inside a JSON string literal of the surrounding text, and not
  straight after a backslash; a template with a slot anywhere else is refused. The value is
  escaped as the inside of a JSON string, so it can only ever be string content.

In `conf` and `json` every `{{` must open a slot naming a declared value. `sha256` is the hex
SHA-256 of `content` as written in the recipe, before any substitution.

## Rules

An apply is checked in this order. Nothing on the machine changes until every check has passed,
and each refusal is the error code `refused` with the fixed word shown.

1. The platform applies recipes, the daemon runs as root and `/proc/self` shows the full sandbox
   (`unsupported`), and the build has an owner key (`no_owner_key`). Neither refusal reads or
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

Before the agent hands a command to the recipe engine it has already checked that Fleet signed it,
for this machine and session, and that it has not expired (`expired`). An expired command does not
spend its seq.

## Actions

Each action looks at the machine first and changes only what differs, so running it again changes
nothing. A step reports only its status (`changed`, `unchanged` or `failed`) and, for the actions
that write a file, the SHA-256 of the file now in place. A failure is a fixed word: `symlink`,
`not_directory`, `not_regular`, `unsafe_directory`, `missing_parent`, `io`, `no_account`,
`account_mismatch`, `unit_changed`, `timeout` or `system`.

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
- `environment`: at most 32 entries, names `[A-Z_][A-Z0-9_]*`, quoted, `%` doubled.
- `restart`: `no`, `on-failure` or `always`.
- `credentials`: reserved and must be empty.
- Every field is printable ASCII and does not end in a backslash, so no field can add a line or
  continue its line onto the next.

Every unit gets `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`,
`PrivateTmp=yes` and empty `CapabilityBoundingSet=` and `AmbientCapabilities=`, after the
recipe's own lines.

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

Commands are run with a fixed environment (`PATH`, `LC_ALL=C`, no pager, no colour), from `/`,
with every name after `--`. Each step has its own deadline, two minutes by default, and is not cut
off when the session ends; the apply stops between steps with `interrupted` instead.

## State and crash safety

The daemon keeps `recipes.json` in its state directory, written atomically, mode `0600`:

```json
{"recipes":{"web":{"hash":"<hex>","step":4,"version":3}},"seq":17,"version":1}
```

- `seq`: the highest command seq accepted.
- per recipe: the highest version tried, the hash of the last attempt, and the last step of that
  attempt that finished (`-1` for none).

The hash is the hex SHA-256 of the SHA-256 of the recipe bytes followed by the canonical JSON of
the values. No value or file content is stored. A damaged or unknown state file refuses every
apply with `state_error`; it is never reset on its own.

The record is stored before the first step and after each step. Each action is idempotent and
every write is atomic, so if the daemon is killed at any instant, applying the same recipe again
converges on the same machine, and the restart rule above makes sure a pending restart is not
lost.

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
