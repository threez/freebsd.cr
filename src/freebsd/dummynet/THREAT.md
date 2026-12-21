# dummynet: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

2 findings: 2 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| PF-7 | info | fixed | Dummynet raw socket created without close-on-exec |
| PF-8 | info | fixed | Dummynet reply parsing trusts kernel-supplied C strings |

## Controls already in place

- src/freebsd/dummynet/api.cr:56-64,219-223 pipe, queue and scheduler numbers, bandwidth, burst, delay, buckets, weight, lmax, priority and queue sizes are range-checked before the `to_u32`/`to_i32` conversions (`check_number`, `check_range`, api.cr:~290-300). The float parameters (packet_loss, red) use comparisons that reject NaN (api.cr:403-405,413-420).
- src/freebsd/dummynet/api.cr:316-322 the scheduler type name is limited to 15 bytes, so `name_bytes` never overruns.
- src/freebsd/dummynet/types.cr:32-39 `Mask` fields are range-checked.
- src/freebsd/dummynet/api.cr:455-471 `fetch` grows its buffer geometrically and stops at 64 MiB.
- src/freebsd/dummynet/api.cr:473-480 `each_object` bounds-checks `header.len` against the reply size before slicing.
- src/freebsd/dummynet/api.cr:482-486 `read` zero-fills the struct and copies at most `sizeof(T)` bytes.
- src/freebsd/dummynet/api.cr:440-447 the raw socket is closed in `ensure`.
- src/freebsd/dummynet/api.cr:263-290 deletes first check that the object exists. Out-of-range numbers return nil and then raise NotFound.

## Findings

### PF-7 Dummynet raw socket created without close-on-exec
- Severity: info
- Status: fixed
- Where: src/freebsd/dummynet/api.cr:440-447 (`LibC.socket(AF_INET, SOCK_RAW, IPPROTO_RAW)`)
- Class: fd leak across fork/exec
- Attacker / precondition: a multithreaded caller that forks and execs in another thread while a dummynet call is in flight.
- Impact: the child can inherit a root raw socket. The window is the duration of one setsockopt or getsockopt call. The runtime project uses `-D without_mt`, so this is unlikely.
- Evidence: the `socket` call uses no `SOCK_CLOEXEC` flag.
- Fix: use `SOCK_RAW | SOCK_CLOEXEC`.
- Control: the dummynet raw socket is created with `SOCK_RAW | SOCK_CLOEXEC` (dummynet/api.cr `with_socket`).
- Test: none (not observable without a multithreaded fork race)
- Residual risk / behaviour change: none.

### PF-8 Dummynet reply parsing trusts kernel-supplied C strings
- Severity: info
- Status: fixed
- Where: src/freebsd/dummynet/api.cr:583 (`String.new(ep.name.to_unsafe)`), 639 (`String.new(sch.name.to_unsafe)`); unaligned header read at api.cr:476
- Class: memory safety
- Attacker / precondition: a malicious kernel module or a corrupted reply only. The socket is root-only. A caller without root cannot reach it.
- Impact: `sch.name` and `ep.name` are 16-byte fields in a local struct copy. If the kernel does not NUL-terminate them, `String.new` reads past the field into the adjacent stack struct. The unaligned `DnId*` read from a `Bytes` slice is harmless on x86 and arm64.
- Evidence: `read` (api.cr:482-486) zero-fills before copying, so a short reply is safe. A full-size unterminated name is not bounded.
- Fix: use `String.new(ptr, LibC.strnlen(ptr, 16))`. This is the same pattern as `PF.read_name`.
- Control: `Dummynet.cstring` (dummynet/api.cr) reads a name field bounded by the field size (`index(0) || N`); used for `ep.name` and `sch.name`. The unaligned header read was not changed (harmless on x86/arm64).
  Update (15.2.0): already fixed (Dummynet.cstring); re-verified, no further improvement possible.
- Test: none (private; needs a hostile kernel reply); update (15.2.0): none
- Residual risk / behaviour change: none.
