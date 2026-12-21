# procctl: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

2 findings: 1 fixed, 1 accepted.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SYS-5 | low | fixed | Reaper.kill / pids / terminate_all act on the nearest reaper even when the caller is not one |
| SYS-6 | low | accepted | Reaper.reap collects every zombie child, including children Crystal is still waiting for |

## Controls already in place

- procctl/api.cr:149-151 `no_new_privs!`, api.cr:234-236 `trace(Disable|DisableExec)`, api.cr:139-142 `pdeathsig=`, api.cr:284-288 `protect` expose the hardening procctl commands.
- procctl/reaper.cr:141 `Reaper.kill` raises unless `rk_killed > 0`; reaper.cr:180-182 `terminate_all` has a bounded wait (`grace + kill_timeout`) and raises `BusyError` instead of looping forever; reaper.cr:213-218 `supervise` always runs `terminate_all`/`release` in `ensure`.

## Findings

### SYS-5 Reaper.kill / pids / terminate_all act on the nearest reaper even when the caller is not one
- Severity: low (needs a privileged or careless caller; impact is host-wide process kill)
- Status: fixed
- Where: procctl/reaper.cr:97-113 (`pids`), reaper.cr:125-143 (`kill`), reaper.cr:169-196 (`terminate_all`), reaper.cr:203-220 (`supervise` is safe because it acquires first)
- Class: authorization / privilege
- Attacker / precondition: a program calls `Reaper.terminate_all` or `Reaper.kill` without having called `Reaper.acquire` (or after `release`), as root or as a user with many processes.
- Impact: procctl(2) documents that `PROC_REAP_GETPIDS` works on "the reaper of the specified process"; for a process that is not itself a reaper this is the next reaper up the tree, normally init(8). `terminate_all` then loops SIGTERM and then SIGKILL (reaper.cr:185-189) over everything init owns that the caller may signal; as root that is essentially the whole system. Nothing in the binding checks `status.owned?` first.
- Evidence: man procctl (PROC_REAP_GETPIDS text, read locally); the binding passes `Target.self` (reaper.cr:136) and never tests ownership. I did not read the kernel source for PROC_REAP_KILL, and did not run it.
- Fix: in `kill`, `pids` and `terminate_all`, call `status` and raise `InvalidError`/`BusyError` unless `owned?` is true and `reaper == Process.pid`.
- Control: `Reaper.ensure_reaper!` (procctl/reaper.cr) calls `status` and raises the new `Procctl::NotReaperError < InvalidError` unless the target is itself a reaper. `kill`, `terminate_all`, `reap` check the caller; `pids(pid)` checks `pid` (default caller), so a pid of another real reaper remains an explicit way to list it; nothing falls through to init. `terminate_all` checks once up front, before signalling; internal loops use unchecked helpers. `supervise` is unchanged (acquires first).
- Test: spec/procctl/reaper_spec.cr "refuses kill, terminate_all, pids and reap when the caller is not a reaper" (also after acquire+release); existing reaper specs unchanged and passing
- Residual risk / behaviour change: `Reaper.pids(pid)` for a non-reaper pid used to return its adopting reaper's list and now raises `NotReaperError`; `kill`/`terminate_all`/`reap` without `acquire` now raise. A reaper that is not the caller cannot be killed (API never offered it).

### SYS-6 Reaper.reap collects every zombie child, including children Crystal is still waiting for
- Severity: low (unverified consequence)
- Status: accepted
- Where: procctl/reaper.cr:155-162
- Class: process management / integrity
- Attacker / precondition: program uses `Reaper.reap`/`terminate_all`/`supervise` while also holding `::Process` objects for direct children.
- Impact: `waitpid(pid, WNOHANG)` on a zombie direct child steals its exit status; the pending `Process#wait` for that child may then fail or report a wrong status. Also pids are taken from a list that can go stale (procctl(2) warns about pid reuse), so a recycled pid that is a direct child of an unrelated part of the program could be reaped.
- Evidence: reaper.cr:157-159 filters only on `zombie? && child?` from the kernel list, no ownership check against Crystal's own children. I could not verify how Crystal's SIGCHLD handler reacts to ECHILD, so the consequence is unconfirmed.
- Fix: document it, or reap only pids that Crystal does not track (for example only reap children whose parent is a process this module started via acquire/supervise); at minimum make the pid check atomic by using the `pi_subtree`/flags re-read right before `waitpid`.
- Control: documentation corrected (`Reaper.reap` doc comment and procctl/README.md): reap collects every zombie direct child the kernel lists, including one a Crystal `Process` still waits for, which then loses its exit status; do not mix. The old comment claimed it does not steal statuses (over-claim).
- Test: none (behaviour is the documented caveat)
- Residual risk / behaviour change: still possible when a program holds `Process` objects for children of the reaper and also calls `reap`/`terminate_all`/`supervise`.
