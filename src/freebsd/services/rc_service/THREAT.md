# services/rc_service: security notes

Part of the library-wide [threat model](../../../../THREAT.md). Usage is in the [README](README.md); the in-process code it wraps is [rc](../../rc/THREAT.md).

## Summary

6 notes: 3 controlled, 3 residual (accepted).

| ID | Severity | Status | Note |
|---|---|---|---|
| SRS-1 | high | accepted | The process runs scripts as root and is not Capsicum'd: its limits are policy |
| SRS-2 | high | controlled | The client must not be able to run anything but an allowed script by name |
| SRS-3 | high | controlled | A script of an untrusted root must not run on the host |
| SRS-4 | medium | accepted | No timeout: a script that never returns holds its call |
| SRS-5 | low | controlled | Output is bounded |
| SRS-6 | medium | accepted | What the scripts do is trusted |

## Threat

Clients: the program that manages services (can be compromised). Inputs: a
name, one of five actions, a flag. What a compromised client should get: start
and stop the services it was configured for, and read their status, nothing
else. The service cannot be confined by Capsicum (it needs `exec` and paths),
so this is the part of the design that carries the whole load.

## Controls

- **Default deny.** `services` and `actions` start empty; `force` is false.
  `check!` runs before `RC::Service.new`; a denied call raises `Api::Denied`
  and nothing is executed.
- **Names, never paths.** The wire carries a name. The allow-list pattern `*`
  cannot match `/`, a space or shell syntax; `RC::Service.new` runs
  `Conf.check_service` (no `/`, no leading `.`, no whitespace) and the script
  is looked up by that name in `/etc/rc.d` and the `local_startup`
  directories of the root. The action is one of five fixed words; there are no
  arguments (`execute(action)` with an empty list).
- **Root flag.** A `root:` other than `/` without a jail needs `trusted_root:
  true` at construction (`UntrustedRootError` otherwise): chroot does not
  confine a root process, so the scripts of a guest tree are code execution as
  root on the host. With a `jail:` the script runs in the jail (`Jail::Handle#run`).
- **Narrowing only (`limit`).** A client can shrink the services its handler may
  run (`Privsep::Allow`, never widen): a name that is not allowed by the
  configuration is `NotCapable`, never added. In a graph process the handler is
  shared by its edges, so a limit is for all of them (it only ever removes
  power); with `Privsep::Daemon` each client has its own.
- **Benign refusals.** `Denied`, `NotCapable` and `NotFound` are declared
  `benign: true`: an honest client asking for a name it may not have is not
  hostile and does not spend the edge's error budget. The rate and in-flight
  limits still bound a flood of them (SVC-5).
- **Launch.** As a graph process it is `sandbox false` (privileged, logged at
  start: privsep THREAT SVC-1); the handler is built from `args:` (the
  configuration), so there is no subclass that could change a default.
- **Environment.** `PATH`, `HOME=/`, `TERM` only (`clear_env`).
- **Bounded output.** `max_output` per stream (default 64 KiB); the rest is
  dropped, `truncated` says so.

## Notes

### SRS-1 Not Capsicum
- Status: accepted. A compromise of this process is root on the host (or in the jail's host side). Keep the list short, use a dedicated process with `harden`, give tenants a `jail:`, restrict who can open the edge, and use the edge limits (`rate`, `max_in_flight`). The handler holds no secrets.

### SRS-2 Only allowed scripts, by name
- Status: controlled. Specs: nothing without configuration; a name that is not on the list, one with `../`, `/etc/rc.d/cron` or `cron; id`; an action that is not allowed; `force` that is not allowed. All raise `Denied` before running anything.
- Residual: the script itself decides what runs. A script in `/usr/local/etc/rc.d` is code the package system or the admin installed. The variables the scripts read (`<svc>_flags`, `_program`) are set by `rc_conf`: allow those only by exact name there (see its SRC-4).

### SRS-3 Untrusted root
- Status: controlled. Constructor check, spec "refuses unknown actions and an untrusted root at construction". The RC module keeps its own check at execution.

### SRS-4 No timeout
- Status: accepted. A script that hangs holds that call (the client's call timeout answers; the script and its fiber continue). The edge's `max_in_flight` bounds how many can hang. Not fixed: killing an rc script half way can leave a service in a worse state than waiting.

### SRS-5 Output
- Status: controlled. `Capture` drops bytes after the limit while the script keeps running (it is not blocked); memory use per call is bounded by `2 * max_output`.

### SRS-6 Script behaviour
- Status: accepted. rc scripts run with the privileges of the process and read rc.conf of their root: whoever can write rc.conf there controls the start options. See `rc_conf` SRC-4.
