# FreeBSD::Procctl

Process control with procctl(2): the reaper (init-style supervision of
descendants), parent-death signals, no-new-privileges, ASLR, stack gaps,
capability-violation traps, tracing, W^X and a few more per-process
controls.

```crystal
require "freebsd/procctl"
```

> **Platform:** FreeBSD. On other platforms the shard compiles, and every
> call raises `FreeBSD::Procctl::UnsupportedPlatformError`. procctl(2) is
> not available in capability mode (`CapabilityModeError`): apply the
> controls before `cap_enter`.

## Targets

Controls take a `Target`: `Target.self` (default), `Target.pid(n)` or
`Target.group(pgid)`. Status calls need the right to observe the target,
`*_CTL` calls the right to debug it. With a group the kernel applies the
request to as many members as it can and fails only if none succeeded.

## Controls

```crystal
P = FreeBSD::Procctl

P.pdeathsig = Signal::TERM       # signal me when my parent exits (self only)
P.pdeathsig                      # => Signal::TERM
P.pdeathsig = nil                # cancel

P.no_new_privs!                  # setuid/setgid bits ignored, irreversible
P.no_new_privs?                  # => true

P.aslr                           # => AslrStatus(policy: NoForce, active: true)
P.aslr = P::Policy::ForceDisable # for images exec'd from now on
P.set_aslr(P::Policy::ForceEnable, P::Target.pid(child))

P.stackgap = P::StackGap::Disable  # cannot be re-Enable'd (InvalidError)
P.trapcap = true                 # SIGTRAP on ENOTCAPABLE / ECAPMODE
P.trace(P::Trace::DisableExec)   # no ptrace/ktrace/dtrace/core, kept over exec
P.trace_status                   # => TraceStatus(disabled: true, tracer: nil)
P.protmax / P.set_protmax        # implicit PROT_MAX policy
P.wxmap / P.set_wxmap            # W^X mappings
P.logsigexit / P.set_logsigexit  # log exits by core-dumping signals
P.protect(descend: true)         # PROC_SPROTECT, protect(1): spare from the OOM killer
```

`Policy` is `ForceEnable`, `ForceDisable` or `NoForce` (follow the
system-wide sysctl). The elfctl(1) flags (`noaslr`, `nostackgap`, …) and
setuid images take precedence over the controls, as procctl(2) documents.

`FreeBSD::Privsep.harden!` still has its own private `PROC_TRACE_CTL`
call; it is equivalent to `P.trace(P::Trace::Disable)` and was left
untouched.

## Reaper

A reaper adopts every orphaned descendant of the process that acquired
it, instead of init(8). That gives a supervisor (or the init of a jail or
container) the whole process tree, however it daemonizes.

```crystal
R = FreeBSD::Procctl::Reaper

R.acquire                        # BusyError if already one
R.status                         # Status: owned?, children, descendants, reaper, child_pid
R.pids                           # => [Descendant(pid, subtree, flags)]; child?, zombie?, reaper?, …
R.kill(Signal::TERM)             # all descendants     => KillResult(killed, failed_pid)
R.kill(Signal::TERM, children: true)       # direct children only
R.kill(Signal::KILL, subtree: child_pid)   # one direct child and what it forked
R.reap                           # waitpid the zombie children, returns how many
R.release
```

`Reaper.supervise` wraps this into init-style cleanup: it acquires (and
leaves an existing reaper alone), yields, then terminates every
descendant (SIGTERM, then SIGKILL after `grace`), collects the zombies
and releases, also when the block raises:

```crystal
R.supervise(grace: 3.seconds) do |reaper|
  Process.new("/usr/sbin/daemon", ["-f", "/usr/local/bin/worker"])
  # ... do the work ...
end # no worker survives, however it forked
```

`Reaper.terminate_all(grace, signal, kill_timeout)` is the cleanup step
on its own; it raises `BusyError` when processes survive SIGKILL for
`kill_timeout` (uninterruptible sleep).

`Reaper.kill`, `terminate_all`, `pids` and `reap` act only for a process that
is a reaper (`Reaper.acquire` first): procctl(2) would otherwise resolve them
to the reaper above the caller, normally init(8), and signal the whole
system. They raise `NotReaperError` (a `InvalidError`) instead. `Reaper.reap`
collects every listed zombie child, also one a Crystal `Process` still waits for.

### Quirks (FreeBSD 15.2)

- `PROC_REAP_KILL` with `REAPER_KILL_CHILDREN` returns ESRCH even when it
  signalled processes (the kernel never clears its initial error).
  `Reaper.kill` trusts `rk_killed` and only raises when it is 0.
- `PROC_REAP_STATUS` for a pid that is not a reaper describes the reaper
  that adopts it; for `pid 1` an unprivileged caller gets ESRCH.
- Zombie descendants stay in `pids` until their parent (for orphans: the
  reaper) collects them; call `reap` (or `terminate_all`) regularly.
- `Process#wait` on a child can block in a `pdfork`ed spec process; the
  specs poll `pids`/`reap` instead.
- Run the specs with `-D without_mt`, as everywhere in this repo.

## Errors

`NotFoundError` (ESRCH), `PermissionError` (EPERM), `BusyError` (EBUSY),
`InvalidError` (EINVAL), `CapabilityModeError` (ECAPMODE), `SystemError`
(other); all `FreeBSD::Procctl::Error` with `op` and `errno`.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
