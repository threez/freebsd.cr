# kqueue: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

2 findings: 2 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SYS-9 | low | fixed | Kqueue#watch_vnode(path) opens blocking and follows symlinks by default |
| SYS-15 | info | fixed | Kqueue max event count and fiber polling have no upper bound (callers only) |

## Also affected

Findings recorded under another module that touch this one:

- SYS-8 (low, fixed): Raw LibC path calls do not reject embedded NUL in the String (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- CLOEXEC present on kqueue, inotify, pf, zfs, devfs, capsicum directory fds (kqueue/api.cr:13,96; inotify/api.cr:20; pf/device.cr:36; zfs/events.cr:74; devfs/ruleset.cr:281; capsicum/directory.cr:99,311,423); jail descriptor sets FD_CLOEXEC (jail/descriptor.cr:20).
- kqueue/api.cr:13 `kqueue1(O_CLOEXEC)`; kqueue/api.cr:96-97 `watch_vnode(path)` opens with O_CLOEXEC, and with `follow: false` also O_NOFOLLOW; api.cr:103,106,179,215 descriptors it opened are tracked in `@owned`, closed on failure/unwatch/close and only those are ever closed.
- kqueue/api.cr:118 timer interval must be positive; api.cr:188 `max` clamped to >= 1; api.cr:249,258 closed state checked in the wait loops.

## Findings

### SYS-9 Kqueue#watch_vnode(path) opens blocking and follows symlinks by default
- Severity: low
- Status: fixed
- Where: kqueue/api.cr:93-98 (flags `O_RDONLY | O_CLOEXEC`, `follow: true` default)
- Class: filesystem (symlink following, special files)
- Attacker / precondition: a root service watches a path in a directory writable by another user (for example `/tmp`, an upload directory).
- Impact: a planted FIFO makes `open(2)` block forever, and with the single-threaded runtime (`-D without_mt`) that blocks every fiber of the process (denial of service). A planted symlink redirects the watch to another file (information about root-only files, such as when `/etc/master.passwd` changes); opening a device node can have side effects. There is no `O_NONBLOCK` and no check that the target is a regular file or directory.
- Evidence: kqueue/api.cr:96-98 as above. Not executed.
- Fix: open with `O_RDONLY | O_CLOEXEC | O_NONBLOCK` (and `O_NOFOLLOW` unless the caller asked to follow), then `fstat` and reject types the caller did not expect; optionally `O_DIRECTORY` when a directory is intended.
- Control: `Kqueue#watch_vnode(path, ..., follow: true, special: false)` opens `O_RDONLY|O_CLOEXEC|O_NONBLOCK` (a planted FIFO cannot block), `fstat`s the descriptor and raises `InvalidError` unless it is a regular file or directory (`special: true` opts out); `follow: false` still uses `O_NOFOLLOW`. Doc recommends `follow: false` for directories others can write.
  Update (15.2.0): `Kqueue#watch_vnode(path)` (src/freebsd/kqueue/api.cr) defaults to `follow: false`, i.e. opens with `O_NOFOLLOW` (a symlink fails with `Error`); `follow: true` opts in. Docs corrected (a link cannot be watched itself).
- Test: spec/kqueue/kqueue_spec.cr "does not block on a planted FIFO and refuses special files", "does not follow a symlink with follow: false..."; update (15.2.0): spec/kqueue/kqueue_spec.cr "does not follow a symlink by default, only with follow: true, and refuses NUL"
- Residual risk / behaviour change (15.2.0): BREAKING: `watch_vnode("/path/that/is/a/symlink")` now raises; pass `follow: true`.
### SYS-15 Kqueue max event count and fiber polling have no upper bound (callers only)
- Severity: info
- Status: fixed
- Where: kqueue/api.cr:188 (`max.clamp(1, Int32::MAX)`), api.cr:247 (`Pointer(LibC::Kevent).malloc(max)`); fiber_poll.cr:43-57 (timer-free poll loop every 1-10 ms while waiting with no timeout)
- Class: resource exhaustion
- Attacker / precondition: caller passes a large `max` (up to 2^31-1 events x 64 bytes); each waiting fiber wakes up to 100 times a second forever.
- Impact: memory spike from a caller-controlled value; constant wakeups for idle waiters. Not reachable by an untrusted party unless the caller forwards their input.
- Evidence: lines as cited.
- Fix: cap `max` (for example 4096); document the wakeup cost or use the event loop when it can register the descriptor.
- Control: `Kqueue#wait` clamps `max` to `Kqueue::MAX_EVENTS` (4096); fiber_poll.cr header documents the 100 wakeups/s cost and the no-timeout wait.
- Test: none (constant clamp; not exercised by a spec)
- Residual risk / behaviour change: `wait(max: > 4096)` returns at most 4096 events per call. Polling cost for idle waiters is inherent and documented.
