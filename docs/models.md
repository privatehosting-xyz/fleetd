# Models

The daemon loads models into the machine's local model server (Ollama on `127.0.0.1:11434`) only
from a **model list** the owner signs. Each entry pins every blob of a model by size and SHA-256.
Fleet chooses which listed model to load; it cannot add a model, a blob, a host or a URL that the
signed list does not hold.

Two actions use the list:

- `model.fetch@1` downloads the pinned blobs of one entry, checks them, uploads them to the model
  server over loopback and creates the model there.
- `model.remove@1` deletes one model from the model server.

Both need Linux with the full sandbox, or macOS under its seatbelt sandbox, and an owner key built
into the binary, the same as `recipe.apply` (see [recipes.md](recipes.md)). The macOS sandbox is
weaker than the Linux one (see the README). On Linux the model server listens on loopback only; on macOS it does so when the recipe that
installs it binds it there, which nothing enforces. On both it has no sign-in, so any local process can reach it. Elsewhere the daemon does not offer the actions and
refuses them as `unsupported`. A list's `class` must be the machine's own class, `macos` on a Mac.

## Format

A list is one JSON object, at most 32 KiB. Unknown fields anywhere are refused.

| Field | Meaning |
| --- | --- |
| `kind` | Always `fleet-model-list`. |
| `format` | Always `1`. |
| `version` | An integer of at least 1. A machine takes a list only with a higher version than the one it holds (see Versions). |
| `class` | The machine class the list is for, such as `inference`. A machine of another class refuses it. |
| `allowed_hosts` | 1 to 16 lower-case host names (no IP address, no port). Every source and every redirect must be on one of them. |
| `min_free_bytes` | Space that must stay free on the staging file system after each download. |
| `max_total_bytes` | The most the model server may hold, in bytes, once the model is loaded: the sizes of all the other models it lists plus this entry. |
| `models` | 1 to 64 entries. |

Each entry:

| Field | Meaning |
| --- | --- |
| `name`, `tag` | The model is created as `name:tag`. The name is lower-case ASCII letters, digits, `.`, `_` and `-`; the tag may also hold upper-case ASCII letters (registries use tags such as `9b-q4_K_M`). Each is up to 64, starts with a letter or digit, and may not hold `..`. Each `name:tag` once per list, compared without case: two entries that differ only in the case of the tag are refused, because the model server compares names without case. |
| `source` | An `https://` base URL on an allowed host, with no user, query, fragment, `..` or trailing slash (a port may be given). A layer is downloaded from `source + "/blobs/" + digest`. |
| `layers` | 1 to 7 layers, each `{digest, size, media_type}`. |

A `digest` is `sha256:` and 64 lower-case hex digits, and each is used once in an entry. Exactly
one layer is the model (`application/vnd.ollama.image.model`, 1 byte to 1 TiB). An entry may also
have at most one projector (`application/vnd.ollama.image.projector`, the vision part of a model)
and at most one draft (`application/vnd.ollama.image.draft`, a small model for speculative
decoding), each 1 byte to 1 TiB and pinned like the model. The others are at most one each of
`application/vnd.ollama.image.template`, `.system`, `.params` and `.license`, each at most 64 KiB,
UTF-8 text; `params` must be a JSON object. Any other media type, adapters included, is refused,
and media types are compared exactly. The sum of an entry's sizes, projector and draft included,
may not exceed `max_total_bytes`.

Matching is without case wherever the model server is involved: a model the server lists as
`name:TAG` is the entry `name:tag`, and the daemon remembers loaded models under the lower-case
`name:tag`. If the server lists the same model under two spellings, the daemon does not take
either as the loaded one.

[examples/models/example-list.json](examples/models/example-list.json) is an example only: its hosts are
`example.com` names and its digests are made up, so nothing would download.

## Signature

The owner signs the exact list bytes with the same Ed25519 SSH key used for recipes, in the
namespace `fleet-model-list`:

```sh
ssh-keygen -Y sign -f owner_key -n fleet-model-list models.json   # writes models.json.sig
```

The signature is at most 4 KiB. A recipe signature (namespace `fleet-recipe`) does not verify as a
model list, and a list signature does not verify as a recipe. Fleet sends the list bytes and the
signature in each `model.fetch`; the daemon checks the signature before it reads anything else.

On a machine where root has turned on development mode, a list without a valid signature is also
taken, and it is used only while the mode stays on. Every other check stays. See Development mode
in the [README](../README.md#development-mode).

### Before you sign

1. Every `allowed_hosts` name belongs to a registry or mirror you trust, and nothing else. A
   redirect to a host off the list fails the download, so add a CDN only if the registry
   redirects there.
2. For each layer, get the registry's manifest for `name:tag` yourself, and copy each layer's
   digest, size and media type from it. Download each blob once and check its byte size and
   SHA-256 against what you wrote.
3. Read the template, system, params and license layers: they become the model's prompt template,
   system prompt, parameters and license. Copy a projector or draft layer only if the registry's
   manifest has one; leaving it out loads the model without vision or without its draft.
4. `class` is the class meant to hold these models, and `version` is higher than the last list
   you signed for that class.
5. `max_total_bytes` is no larger than the disk the model server writes to can hold, and
   `min_free_bytes` leaves the machine room to run.

## Actions

`model.fetch@1` takes `{list, signature, name, tag}`: the list bytes (base64 in JSON), the
signature text, and the entry to load. It returns `{model, list_version, present, fetched,
uploaded, skipped, bytes, unlisted, started_ms, elapsed_ms}`: `present` when the model was already
loaded from this very entry and nothing was done, `fetched` and `uploaded` count blobs downloaded
and uploaded, `skipped` counts blobs the model server already held, `bytes` is what was downloaded,
and `unlisted` names the models the server holds that the list does not. Times are Unix
milliseconds and milliseconds.

`model.remove@1` takes `{name, tag}` and returns `{model, removed, unlisted, started_ms,
elapsed_ms}`. `removed` is false when the server did not hold the model. Remove is not signed by
the owner: it can only take away, never add.

To take the models off a machine along with fleetd and everything else its recipes made, see
`daemon.purge@1` in [purge.md](purge.md) (`keep_models` keeps the model files).

Neither action takes a seq, and only one runs at a time on a machine; a second gets `busy` with
`model_running`. That command is not remembered, so Fleet may send it again, with the same id or a
new one, once the first has answered. They run beside recipes and chats, not in their place.

A **refusal** (`refused`) changes nothing on the machine, except that `over_total` comes after a newer list has been stored (it needs the model server's answer); nothing is downloaded or uploaded in any case:

| Word | Meaning |
| --- | --- |
| `unsupported` | This daemon does not load models (not Linux or macOS, or not the sandbox the platform needs). |
| `no_owner_key` | The build has no owner key. |
| `bad_args` | The args are malformed or too large, or the name or tag is not allowed. |
| `bad_signature` | The signature does not check against an owner key in the `fleet-model-list` namespace. |
| `bad_list` | The signed bytes are not a valid list. |
| `wrong_class` | The list is for another class. |
| `rollback` | The list's version is lower than the one held. |
| `version_reused` | The list has the held version but other bytes. |
| `not_in_list` | The list has no such `name:tag`. |
| `over_total` | Loading it would pass `max_total_bytes`. A newer list is already taken by then. |
| `state_error` | The model state or the staging folder could not be read or written, or is not safe. |

A **failure** (`failed`) may leave staged or uploaded blobs, which a rerun reuses:

| Word | Meaning |
| --- | --- |
| `download` | A blob could not be downloaded: refused connection, bad status, a redirect off the allowed hosts, to HTTP or past 5 redirects. |
| `size_mismatch`, `hash_mismatch` | A blob is not the one pinned. The partial download is deleted. |
| `no_space` | Less than `min_free_bytes` plus the blob would be free, checked before each download and again before the upload of the model, projector or draft, since the staged copy stays on disk while the model server writes its own. |
| `timeout` | A download stalled, ran slower than 1 MiB/s, or the whole fetch ran out of time. |
| `io` | The staging folder could not be written or read. |
| `server_down` | The model server did not answer as expected. |
| `upload`, `create` | The model server did not take a blob or create the model; `create` also covers a small layer that is not UTF-8 or a `params` layer that is not a JSON object. |
| `not_visible` | The server did not list the model it created. |
| `list_changed` | A newer list was taken while this fetch ran; nothing was created. |
| `delete`, `still_present` | Remove failed, or the server still lists the model after deleting it. |

## How a fetch runs

1. Check the args, the signature, the list, the class and that the entry is in it.
2. Apply the version rule, and store the list when it is newer.
3. Ask the server's `/api/tags`; if it lists `name:tag` with the digest the daemon recorded for
   this entry, return `present`.
4. Check `max_total_bytes` and the free space, and set the overall deadline: per layer twice
   (2 minutes plus its size at 1 MiB/s), plus 5 minutes plus the size of the model, projector and
   draft at 16 MiB/s for the create call, at most 24 hours.
5. Stage each small layer and read it in.
6. For the model layer, then the projector and the draft: skip each if the server already has the
   blob (`HEAD /api/blobs/...`);
   otherwise stage it, check the free space again, upload it while hashing it again, confirm with `HEAD`, and delete the staged
   copy.
7. Read the held list again; if it changed, fail with `list_changed`.
8. `POST /api/create` with the blob digests and the small layers' text (never `from`, so the server
   pulls nothing), then check `/api/tags` lists it, record it and delete the staged copies. The
   daemon never writes the manifest: it names the blobs under fixed names, `model.gguf` and
   `mmproj.gguf` in `files` and `draft.gguf` in `draft_files`, and the model server writes the
   manifest from its own name for the model. Nothing a list gives is used as a path or run. The
   model server sets a file's media type from the GGUF itself, so a projector layer that is
   not a projector GGUF does not load as one, and it refuses an adapter GGUF. A model server too
   old to know `draft_files` ignores it and creates the model without the draft.

Dropping an entry from a newer list does not remove the model; use `model.remove`.

## Download

The download runs **inside the daemon, under the daemon's sandbox**. It reuses the code and limits
of the recipes' `file.fetch`: HTTPS with TLS 1.2 or later, no proxy, no compression, no user in a
URL, only public addresses dialled, a stall timeout and a 1 MiB/s floor, and the bytes read capped
at the pinned size plus one while the size and SHA-256 are checked. A model download adds: the
first URL and every redirect must be on `allowed_hosts`, at most 5 redirects (recipes keep 3),
never to HTTP, the overall deadline above, and one fetch at a time. `Authorization` and cookies are
never sent on.

So a flaw in the TLS or HTTP code that a hostile server could exploit runs as root in the daemon's
sandbox. On Linux that sandbox holds the capability `CAP_CHOWN` and no other, `NoNewPrivileges`, the
`@system-service` system calls without `@privileged` and `@resources`, the address families
`AF_INET`, `AF_INET6` and `AF_UNIX`, a read-only root file system with only the state directory,
`/etc/fleet` and `/opt/fleet` writable, and systemd's private socket. From there it could read the
machine key, change recipe files, drive systemd units and reach the network; it could not load a
kernel module or write the rest of the file system.

**On macOS the sandbox is far weaker** (see "Weaker than Linux" in the README): a denylist of a few
directories and no dropped privilege. A flaw there gives close to full root on the machine. It can
write anywhere outside the denied directories, `/Library/LaunchDaemons` among them, so it can plant
a job that launchd loads at the next boot outside any profile, and it can read other daemons'
state and the keychains. The model list's signature, the host list and the pinned sizes and
digests limit what a hostile server can ask for, but they do not contain a flaw in the download
code. A separate unprivileged download account,
which would hold none of that, is a planned follow-up: the download sits behind one small interface
for it.

Blobs are staged in `models/` under the state directory, which the daemon makes with mode 0700 and
opens without following a link; it refuses the folder unless it is a directory owned by root with
no access for group or others. Every name in it is reached from that open folder, never through a
link: a link, FIFO or file planted under a blob's name is removed, not followed, and a directory
there fails with `io`.

## Model server

The blob upload, the create call, `/api/tags` and `/api/delete` go to `127.0.0.1:11434` only: the
address is a constant, the transport refuses to dial anything else, no proxy is used and redirects
are not followed. The model server itself never reaches the internet on Linux, where its unit is loopback only. On
macOS the unit a recipe makes gets no network limit (see the README), so nothing but the recipe's
own content keeps the model server off the network there. The create call never names a model to
pull.

**Accepted risk:** the model server's API has no sign-in. Any process on the machine that can reach
loopback can upload, create or delete models there, as it already can for chats. The daemon checks
on each fetch that the model the server lists has the digest it recorded, and loads again when it
does not, but it cannot stop a local process changing the server between fetches.

On a Mac a local user could also take port 11434 before the model server starts, and then answer
the daemon's uploads and calls in its place; the daemon cannot tell which process holds the port.

## State and crash safety

The daemon keeps `models.json` in its state directory (mode 0600, written atomically): the held
list and its signature, its version and hash, and for each loaded model the hash of the entry it
was loaded from and the digest the server gave it. `models.lock` keeps two daemons from running a
fetch at once. On every start the daemon sweeps the staging folder, holding the same lock: it deletes `.part` files and
every name that is not a blob of the held list, and leaves a directory there with a warning.

The daemon may be killed at any instant. These are the states a kill can leave, and how the next
start or the rerun of the same fetch resolves each:

| Left behind | Resolved by |
| --- | --- |
| A newer list stored, nothing else | The rerun takes the same list as held (same version, same bytes) and goes on. |
| A `.part` file | Deleted at start and before each download; the download starts again from the first byte (no resume). |
| A staged blob | Kept if its size and hash are still the pinned ones, else deleted and downloaded again. A blob no longer in the held list is deleted at start. |
| A blob uploaded, staged copy still there | The rerun's `HEAD` finds the blob on the server and skips the upload; the staged copy is deleted once the model is created. |
| The model created, not yet recorded | The rerun does not trust it: it creates the model again from the same blobs (no download, no upload) and records it. |
| The model recorded, staged copies still there | The rerun returns `present`; the sweep at start deletes copies not in the held list, the rest are deleted by the next fetch of that entry. |

## Limits

| Limit | Value |
| --- | --- |
| List | 32 KiB, 64 entries, 16 hosts |
| Signature | 4 KiB |
| Layers | 7 per entry; model, projector and draft 1 TiB each, small layers 64 KiB |
| Redirects | 5, all on `allowed_hosts`, HTTPS only |
| Download speed floor | 1 MiB/s |
| Whole fetch | 24 hours at most |
| Loaded models remembered | 256 |
| Model server answers read | 64 KiB, 256 KiB for `/api/tags` |

## Not yet

- No separate download account (see Download).
- No resumed downloads.
- Free space is measured only on the staging file system, not where the model server writes.
- Adapter layers, and other manifest fields, are not supported.
