# Mac memory facts

On a Mac the facts carry a `mac_memory` object next to `memory`, so Fleet can tell how much room a
model has. It is read-only measurement: nothing is tuned, signalled or changed. (The audio daemon
mitigation, which does signal one process, is separate; see [audio.md](audio.md).) Linux and an older
daemon send no `mac_memory`, and an older Fleet ignores it.

## What is read

| Field | Source |
|---|---|
| `memory.total` | `hw.memsize` sysctl (already in `memory`) |
| `page_size`, `free`, `active`, `inactive`, `wired`, `compressed`, `purgeable` | one run of `/usr/bin/vm_stat` (fixed path, timeout, capped output, which the facts already ran for `memory.available`); page counts times the page size it reports, in bytes |
| `swap_total`, `swap_used` | `vm.swapusage` sysctl |
| `pressure` | `kern.memorystatus_vm_pressure_level` sysctl: 1 `normal`, 2 `warn`, 4 `critical` |
| `gpu_wired_limit_mb` | `iogpu.wired_limit_mb` sysctl, Apple silicon only |
| `usable_for_models` | derived, below |

`compressed` is the memory the compressor occupies, not the data in it. Apple documents no way to
read the pressure level on demand, so it is a plain sysctl read that may stop working in a future
macOS; then it reads `unknown`.

A value that could not be read is left out of the object, never written as 0, and `pressure` is
then `unknown`. The one 0 that is a real reading is `gpu_wired_limit_mb`: no limit is set and the
system default applies.

## Usable for models now

`usable_for_models` is deliberately low. With `free` and `purgeable` from the table (vm_stat's
free count already leaves out speculative pages):

1. `usable = free + purgeable`. Inactive pages are not counted: they hold program memory that can
   only be reclaimed by compressing or swapping it.
2. On Apple silicon the GPU shares the machine's memory, so the result is also capped at the GPU
   limit minus `wired`: `usable = min(usable, limit - wired)`. The limit is `gpu_wired_limit_mb`,
   or two thirds of `memory.total` when that is 0 or unreadable. Wired memory includes what the
   kernel holds, which makes the cap lower still.
3. Never below 0. At `critical` pressure it is 0.

It is left out when `free`, `purgeable` or `pressure` is unknown, or on Apple silicon when `wired`
or the total is unknown. It is an estimate for deciding whether a model may fit, to be checked
against measured values after the model loads.
