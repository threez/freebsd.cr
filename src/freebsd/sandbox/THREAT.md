# sandbox: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Also affected

Findings recorded under another module that touch this one:

- SBX-7 (medium, fixed): Casper services are installed unrestricted unless the caller narrows them (fail-open defaults) (see [src/freebsd/casper/THREAT.md](../casper/THREAT.md))
- SBX-8 (low, partly-fixed): No inherited-fd sweep before `cap_enter`; `open` directive hands out full-rights fds by default (see [THREAT.md](../../../THREAT.md))
- SBX-13 (low, fixed): Strings chosen by a child flow unsanitised into main's stderr and the audit record (see [src/freebsd/privsep/THREAT.md](../privsep/THREAT.md))

## Controls already in place

- src/freebsd/sandbox/define.cr:13-15 and 554-561 the `bind` listener fd gets `DEFAULT_LISTENER_RIGHTS` unless the caller opts out. define.cr:539 `directory` defaults to `[:lookup,:read,:fstat]`.
- src/freebsd/sandbox/define.cr:577-592 order is jail enter -> harden -> privdrop -> `cap_enter` -> edges. `harden` is on by default in every child (define.cr:493, `harden = is_child`).
- src/freebsd/sandbox/define.cr:711-725 the privileged listener is bound from a literal IP (no DNS).

## Privileged graph processes (`sandbox false`)

The `sandbox false` directive of a `process` skips `cap_enter` for that process (and only that one). It is deliberately loud (a stderr line at start) and documented as a decision, not a default; the risk and the compensating controls are recorded as SVC-1 in [privsep/THREAT.md](../privsep/THREAT.md).
