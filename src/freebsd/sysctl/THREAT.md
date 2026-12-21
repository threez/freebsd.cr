# sysctl: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 partly-fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| PF-10 | info | partly-fixed | sysctl.set takes any name and an unterminated string |

## Also affected

Findings recorded under another module that touch this one:

- PF-6 (low, fixed): Unbounded growth loops driven by kernel-reported sizes (see [src/freebsd/pf/THREAT.md](../pf/THREAT.md))

## Controls already in place

- src/freebsd/sysctl/api.cr:14-24 `mib` is limited to CTL_MAXNAME entries, and an empty name is rejected.
- src/freebsd/sysctl/api.cr:122-130 `set` refuses nodes, read-only OIDs and boot-only tunables.
- src/freebsd/sysctl/api.cr:244-256 `set` checks that the value kind matches the OID kind (integer, string, bytes) and that integers fit the kind's range (Int128 comparison) before writing.
- src/freebsd/sysctl/api.cr:196-204 struct accessors verify the struct name and the minimum size before indexing.
- src/freebsd/sysctl/api.cr:332-346 `read` sizes the buffer with a margin and retries on ENOMEM (capped at 1<<30). `query` (api.cr:308-328) is capped at 1<<20.

## Findings

### PF-10 sysctl.set takes any name and an unterminated string
- Severity: info
- Status: partly-fixed
- Where: src/freebsd/sysctl/api.cr:122-130, 247-249
- Class: authorization
- Attacker / precondition: a root (or jail root) caller passing a name or value from untrusted input.
- Impact: any writable OID can be set (`security.*`, `net.*`, `kern.*`). The library adds no allowlist. The kernel enforces root, securelevel and jail visibility, and the README states this. String values are written with `value.to_slice` and no NUL terminator. I could not verify whether the kernel always NUL-terminates written strings. I did not check this against the kernel source.
- Fix: document that callers must allowlist OID names. Optionally append a NUL to string values.
- Control: `Sysctl.set` (sysctl/api.cr `encode`) now writes string values with a terminating NUL (as sysctl(8) does) and raises InvalidError for a string with an embedded NUL. No OID allowlist is added; sysctl/README.md says callers taking OID names from untrusted input must allowlist them.
- Test: spec/sysctl/sysctl_spec.cr "refuses a string with a NUL byte before writing (PF-10)" (the NUL-terminator write is covered by the existing root spec "writes and restores a string OID", which could not run here as non-root)
- Residual risk / behaviour change: any writable OID can still be set by a root caller. The NUL terminator is new on the wire for string OIDs; the root specs for string OIDs run in CI as root on FreeBSD 15.2 and pass (since 15.1.43).
