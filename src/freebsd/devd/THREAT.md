# devd: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SYS-12 | low | fixed | devd client: unbounded line buffer, last-value-wins field parsing |

## Controls already in place

- devd/connection.cr:21,132 fixed 64 KiB read buffer; connection.cr:56-58 malformed lines are skipped, not fatal; devd/event.cr:53-62 a line must start with `!`, `+`, `-` or `?`; devd/event.cr:67 a notification without `system=` raises `ParseError`; devd/rctl.cr:28-32 pid/ruid/rule are parsed with `to_i32?`/`to_u32?` and the rule re-parsed, anything else returns nil.
- devd/connection.cr:30 default socket paths are fixed under `/var/run` (root-owned directory); the connection is read-only (devd never accepts writes).

## Findings

### SYS-12 devd client: unbounded line buffer, last-value-wins field parsing
- Severity: low
- Status: fixed
- Where: devd/connection.cr:142-145 (`@partial` grows until a newline arrives, `@pending` unbounded), devd/event.cr:97-109 (`data[key] = value`, later pairs override earlier), devd/event.cr:66-70 (`system`/`subsystem`/`type` taken from the hash after the whole line is parsed)
- Class: resource exhaustion / parsing untrusted input
- Attacker / precondition: devd (root) is the peer, so the line buffer problem needs a hostile or buggy socket at a caller-supplied path (`Devd.open(path)`). The field problem needs a kernel notification that embeds an attacker-influenced unquoted string (for example an interface or device name) before the real `type=`; I could not verify that devctl quotes every such field, so treat it as unverified.
- Impact: a peer that never sends a newline makes the client allocate without limit (each read appends and re-copies, quadratic). With duplicate keys, an injected `type=...` later in the line replaces the kernel's `type`, so an event can be classified as something else (affects `wait_for`, `each(type: ...)` filters and `RctlEvent.from`).
- Evidence: connection.cr:142 `@partial + String.new(...)`, no cap; event.cr:104 plain assignment.
- Fix: cap `@partial` (for example 64 KiB, devd's own limit is much smaller) and reset or raise when exceeded; keep the first occurrence of `system`/`subsystem`/`type` (ignore later duplicates) or reject lines with duplicate reserved keys.
- Control: devd/connection.cr caps a line at `Connection::MAX_LINE` (64 KiB): a longer unterminated or terminated line closes the connection and raises `Devd::LineTooLongError`. devd/event.cr `Event.pairs` keeps the first occurrence of a key, so a later injected `system=`/`subsystem=`/`type=` cannot replace the kernel's.
- Test: spec/devd/devd_spec.cr "keeps the first system/subsystem/type when a field repeats", "closes the connection on a line that never ends" (spec/devd/spec_helper.cr fake server now ignores IO::Error from a client that hung up)
- Residual risk / behaviour change: for duplicate keys in non-reserved data the first value now wins (was last).
