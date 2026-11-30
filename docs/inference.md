# Inference chats

`inference.chat` (version 1, and version 2 with `think`) asks the daemon to send one chat to the model server on the machine's own
loopback and stream the answer back over the session. It does not change the machine, so it is a
read-only command (Seq 0), bound like every command to its machine, session and expiry.

The daemon lists `inference.chat@1` and `inference.chat@2` in its hello only when it runs the action. Version 2 is version 1 plus the optional `think` argument; version 1 refuses `think` as `bad_args`, so a server sends `think` only in a version 2 command, and only to a daemon whose hello lists it. A daemon that does not run it answers `unknown_action`;
releases before this one answer `bad_args` (`takes no arguments`) instead.

## Where the request goes

The daemon sends `POST http://127.0.0.1:11434/api/chat` and reads `GET
http://127.0.0.1:11434/api/tags`. Both URLs are constants in the code. Nothing Fleet sends, nothing
in the policy and nothing in the environment changes the host, the port, the path or the headers:

- the HTTP client dials only `127.0.0.1:11434` over TCP and refuses any other address;
- no proxy is used, whatever the environment says;
- redirects are never followed (a 3xx answer is refused as a status other than 200);
- the only request header the daemon sets is `Content-Type: application/json`.

The request body is built from a typed struct, so it can only ever hold these fields:

| Field | Value |
|---|---|
| `model` | the checked model name, with `:latest` added when no tag is given |
| `messages` | the chat's messages, each `role` and `content` only |
| `stream` | always `true` |
| `keep_alive` | always `"5m"` |
| `options.num_predict` | `max_tokens`, default 1024 |
| `options.num_ctx` | `context_tokens`, default 4096 |
| `options.temperature` | `temperature_milli / 1000`, only when given |
| `think` | `true` when the chat sets `think`, otherwise `false` (see Reasoning models) |

Images, tools, `format`, `template`, `raw` and a top-level `system` cannot be sent.
A system prompt can only be a message with the `system` role.

## Arguments

```json
{
  "model": "llama3.2:3b",
  "messages": [{"role": "user", "content": "Say hello."}],
  "max_tokens": 256,
  "context_tokens": 4096,
  "temperature_milli": 700,
  "think": false,
  "timeout_ms": 60000
}
```

Unknown fields, duplicate keys and invalid UTF-8 are refused.

| Field | Rule |
|---|---|
| `model` | `[namespace/]name[:tag]`, at most 128 bytes. The namespace and name are lower-case letters, digits, `_` and `-` (the name may also have `.`), each 1 to 64 characters. The tag is letters, digits, `.`, `_` and `-`. A host part (a namespace with a dot, a port, or more than one `/`) and `..` are refused. |
| `messages` | 1 to 64 messages. `role` is `system`, `user` or `assistant`. `content` is non-empty UTF-8 with no control characters except tab, newline and carriage return; all contents together at most 32 KiB. |
| `max_tokens` | 0 (default 1024) to 4096 |
| `context_tokens` | 0 (default 4096) or 256 to 8192 |
| `temperature_milli` | 0 to 2000, in thousandths; omitted means the model's own |
| `think` | version 2 only; optional boolean, default `false`: let a reasoning model reason and pass its reasoning on (see Reasoning models). A version 1 command that sets `think` true is `bad_args`; `think: false` is accepted. |
| `timeout_ms` | 0 (default 120000) or 1000 to 300000: a duration counted from when the daemon accepts the chat, not a time of day, so the two clocks need not agree |

## The exchange

1. The server sends the command.
2. The daemon checks the arguments, then takes the one chat slot (see Limits), then reads the
   model server's model list and checks the model is on it. A failure at any of these is the
   command's result, a refusal (below), and the model is not asked.
3. Otherwise the result is OK, with this data:

   ```json
   {"request": "<command id>", "model": "llama3.2:3b", "accepted_ms": 1764300000123, "timeout_ms": 60000}
   ```

   `model` is the name as sent to the model server. `timeout_ms` is the bound the chat runs
   under; it may be less than asked (see Limits). It counts from acceptance (`accepted_ms`), so
   the model list check, the answer and any wait for the connection all fall inside it. The done
   comes no later than `timeout_ms` after acceptance, plus at most one delta write already in
   flight (itself bounded at 15 s).
4. The daemon sends `inference.delta` messages, `{"request", "seq", "text"}`. `seq` counts from 1.
   `text` is at most 8 KiB, valid UTF-8, and split only between characters. Deltas are not signed
   one by one.
5. The daemon ends with one `inference.done`, signed by the machine key over its canonical JSON
   with purpose `inference-done`:

   ```json
   {"done": {"machine": "...", "session": "...", "request": "<command id>",
             "deltas": 12, "bytes": 3456, "sha256": "<hex>",
             "stop": "stop",
             "prompt_tokens": 20, "output_tokens": 300,
             "load_ns": 0, "prompt_ns": 0, "generate_ns": 0, "total_ns": 0,
             "started_ms": 1764300000125, "elapsed_ns": 4100000000},
    "sig": "<base64>"}
   ```

   `deltas`, `bytes` and `sha256` cover exactly the text of the deltas sent before the done, in
   order, so the server can tell it got all of them unchanged. The hash proves only what the
   daemon received from the loopback model server and passed on; it says nothing about whether
   that server or its model is genuine. A done holds either `stop` or
   `error`, each from a fixed set; it never carries the model server's own error text. Token counts
   and the `*_ns` durations are what the model server reported (0 when it did not);
   `started_ms` (Unix milliseconds) and `elapsed_ns` are the daemon's own measure.

The server may send `inference.cancel`, `{"request": "<command id>"}`, at any time. It is not
signed: it can only stop a chat of its own session, which anyone on the path could do by
dropping the connection. An unknown request id is ignored; a malformed cancel ends the session.
When the session ends, its chat is stopped.

The same command id sent again gets its first result again and does not start a second chat.
A refused command is not remembered, so the same id may be sent again once the reason is gone.
That includes a refusal from the model list check (`model_server_down`, `unknown_model`,
`deadline` and the rest), which comes after the slot was taken: the id is forgotten with it.

## Limits

These are daemon constants; Fleet cannot change them.

| Limit | Value |
|---|---|
| Chats at a time | 1 machine-wide; another is refused `busy` / `inference_running` |
| Chats accepted per minute | 20 |
| Generation time per hour | 30 minutes, counted from when each chat starts asking the model to when it ends. A chat's timeout is cut to what is left, and less than 1 second left refuses it. |
| Least charge per chat | 5 s: every chat that asked the model counts at least this much of the hour, however soon it ended, so many short chats cannot load models faster than the hourly time allows. A chat refused before the model is asked costs nothing. |
| Model switches per hour | 12: a chat that asks a different model than the last one is a switch (the first model after the daemon starts is not). Past 12 in the last hour a chat for another model is refused `model_switch_cap`; the last model may still be used. |
| One streamed line from the model server | 64 KiB |
| Answer text | 256 KiB; the model is stopped there, cut between characters (`output_cap`) |
| Model list | 256 KiB, 256 names, 2 s to answer, reused for 10 s; a failure is not reused |
| Model server response headers | 16 KiB |
| Delta | 8 KiB of text |
| Deltas sent | at most one every 100 ms per chat; text that arrives in between is merged into the next |
| Deltas waiting | 16 per chat |
| Waiting for the connection | 10 s (see Backpressure) |

These counts are the machine's, not the session's: reconnecting does not reset them. Only a
daemon restart does.

## Writing to the session

All messages after the handshake go through one writer. Results, recipe steps, heartbeats and
dones always go ahead of deltas that are waiting. A chat's deltas wait in a bounded queue; while
they wait, new text is appended to the last one, never past 8 KiB.

### Backpressure

When the queue is full the chat waits for the writer. If it still cannot queue its text after
10 seconds, or the queue is not written out within 10 seconds of the answer ending (or by the
chat's deadline, if that comes first; the error is then `deadline`), the daemon
stops asking the model, drops the deltas still waiting and ends the chat with error
`backpressure`. A delta already being written is waited for, so the done's totals match what was
sent. A single write that takes more than 15 seconds ends the session.

## Recipes

While a `recipe.apply` runs, no chat runs. An apply that starts stops the running chat, which
ends with error `recipe_running`; a chat sent while an apply runs is refused `recipe_running`.

## Refusals

A refusal is the command's result, with `ok` false, an error code and a fixed word as its message.

| Code | Message | Why |
|---|---|---|
| `bad_args` | `missing_args` | there are no arguments, or they are `null` |
| `bad_args` | `bad_args` | the arguments do not decode, have an unknown field or a duplicate key |
| `bad_args` | `bad_model` | the model name is outside its grammar |
| `bad_args` | `bad_messages` | no messages, too many, a bad role, bad text, or over 32 KiB together |
| `bad_args` | `bad_options` | `max_tokens`, `context_tokens` or `temperature_milli` out of range |
| `bad_args` | `bad_timeout` | `timeout_ms` out of range |
| `busy` | `inference_running` | another chat is running on this machine |
| `refused` | `duty_cap` | 20 chats were accepted in the last minute, or less than 1 s of the hour's generation time is left |
| `refused` | `recipe_running` | a recipe.apply is running, or started while the model list was read |
| `refused` | `model_server_down` | the model server did not answer its model list with a usable one (unreachable, a status other than 200, too large, not JSON, slow) |
| `refused` | `unknown_model` | the model server does not list the model |
| `refused` | `model_switch_cap` | 12 model switches in the last hour, and this chat asks for another model |
| `refused` | `deadline` | the chat's `timeout_ms` passed while the model list was read |
| `refused` | `cancelled` | the chat was cancelled, or its session ended, while the model list was read |
| `refused` | `commands that change the machine are not supported` | the command carries a Seq |
| `refused` | `expired` | the command's expiry has passed |
| `unknown_action` | | the daemon does not run inference.chat |

## Reasoning models

By default (`think` absent or false) the daemon asks the model server not to reason (`"think":
false` in the chat request), so a reasoning model spends `max_tokens` on the answer. Ollama
accepts the field for every model.

Some models reason even with reasoning turned off. The model server keeps that text apart from
the answer, and the daemon does not pass it on. When the chat ends with reasoning but no answer
text (nothing but whitespace counts as none), the done's `stop` is `empty_answer` (unless it was cut at
the size limit or ended for another reason). A server older than this word does not know it and
rejects such a done, so update it before the daemon.

With `think: true` the daemon sends `"think": true`, and passes the model's reasoning on as
text in the same delta stream, hashed and counted like the rest: `<think>`, the reasoning, then
`</think>`, then the answer. The block opens at the first reasoning text and closes before the
first answer text that is not only whitespace (whitespace between reasoning pieces stays inside
the block). Reasoning that arrives after answer text opens a second block. An open block is also
closed when the chat ends any other way: at the end of the chat if no answer came, and on a read
error, a line over the limit, a stream with no final line, an error from the model server, or a
cancellation or time-out, as long as the connection still takes the text. The one case that
leaves it open is the connection refusing text (`backpressure`). A model that does not reason
sends plain text with no block. Reasoning bytes count against the 256 KiB reply limit; when the
limit is reached inside reasoning the block is closed (room for the closing tag is kept back)
and the chat ends `output_cap`. A chat that asked to think and got only reasoning is not
`empty_answer`: it ends with the model's own reason (`stop` or `length`), and the reply is the
block alone.

A model that does not support thinking is refused by Ollama with a 400 whose body mentions
think ("does not support thinking"). The daemon then asks once more with `"think": false`, before
anything was sent on, so the chat runs as if `think` was not set and any reasoning the model
still sends is dropped as above. It is not an error and nothing tells the caller. As a further
fallback for other or older servers, a 400 that names think to that request is answered by one
more request without the field; any other 400 is `upstream_status`.

## Done errors

| `stop` | Why |
|---|---|
| `stop` | the model ended its answer |
| `length` | the model reached `max_tokens` |
| `output_cap` | the daemon stopped the model at 256 KiB of text (reasoning included) |
| `other` | the model server gave another reason |
| `empty_answer` | the model sent reasoning text but no answer (its `max_tokens` went to reasoning) and `think` was not set; the reasoning is not passed on, and `bytes` is 0 unless whitespace came back |

| `error` | Why |
|---|---|
| `cancelled` | the server sent `inference.cancel` |
| `deadline` | the chat's `timeout_ms` passed |
| `duty_cap` | the chat ran out of the hour's generation time |
| `backpressure` | the connection did not take the deltas in time |
| `recipe_running` | a recipe.apply started |
| `upstream_unreachable` | the model server could not be reached |
| `upstream_status` | the model server answered with a status other than 200, a redirect among them |
| `upstream_bad` | the answer was not JSON lines, not UTF-8, had a line over 64 KiB or a negative count, or ended before its last line |
| `upstream_error` | the model server reported an error (its text is not passed on) |
| `failed` | anything else |

A chat whose session ends sends no done: the server sees the session end instead.
