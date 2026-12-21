# inotify: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 accepted.

| ID | Severity | Status | Finding |
|---|---|---|---|
| SYS-14 | info | accepted | Inotify events report a path string, not the object that was watched |

## Also affected

Findings recorded under another module that touch this one:

- SYS-8 (low, fixed): Raw LibC path calls do not reject embedded NUL in the String (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- inotify/api.cr:20 `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)`; inotify/event.cr:124,130 record header and name length are bounds-checked against the buffer before slicing; event.cr:134-135 name cut at NUL; inotify/api.cr:5,12,148 fixed 16 KiB read buffer; api.cr:151 watch table entry removed on `IN_IGNORED`.

## Findings

### SYS-14 Inotify events report a path string, not the object that was watched
- Severity: info
- Status: accepted
- Where: inotify/event.cr:111-115 (`Event#path` = stored watch path joined with name), inotify/api.cr:46-57 (`watch(path)` follows symlinks unless `Mask::DontFollow` is passed; default `AllEvents` does not include it), inotify/api.cr:52,75 (`@watches[wd] = path`)
- Class: filesystem (TOCTOU)
- Attacker / precondition: a privileged watcher acts on `event.path` (opens, chmods, reads) in a directory writable by a less-privileged user.
- Impact: after the watched directory is renamed or a path component replaced by a symlink, `event.path` names a different file than the one the event refers to; acting on it is a check-then-use race. The watch table is not updated on `IN_MOVE_SELF`.
- Evidence: the path is captured at `watch` time and never refreshed.
- Fix: document it; prefer `watch(dir_fd, name)` (api.cr:69, `inotify_add_watch_at`) and operate on events with `openat` relative to the directory descriptor; consider adding `DontFollow` by default for path watches.
- Control: documented in `Inotify#watch` doc comment: `Event#path` is the registered string, not the watched object; privileged watchers should watch a directory descriptor and use openat; `Mask::DontFollow` recommended for path watches in writable directories. Default unchanged.
- Test: none (documentation)
- Residual risk / behaviour change: the check-then-use race on `event.path` remains for callers that act on it.
