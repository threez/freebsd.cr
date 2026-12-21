# mount: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| FS-10 | info | fixed | Mount::Spec accepts no nosuid/noexec defaults and relative `from` |

## Also affected

Findings recorded under another module that touch this one:

- FS-7 (low, partly-fixed): Path-based operations follow symlinks by default and use check-then-use (ACL, ExtAttr, FileFlags, Mount, Devfs) (see [THREAT.md](../../../THREAT.md))
- FS-8 (low, fixed): Embedded NUL bytes silently truncate strings passed to C (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- src/freebsd/mount/spec.cr:33 mount point must be absolute; spec.cr:34 type must not be empty
- src/freebsd/mount/api.cr:166-175 nmount strings are copied to fresh NUL-terminated `Bytes` and kept alive (api.cr:187) until after the call
- src/freebsd/mount/api.cr:179-184 `errmsg` buffer is a zeroed 256-byte `Bytes`, so reading it back is bounded
- src/freebsd/mount/api.cr:7-14 `getfsstat` is sized from a first call (+4 slack) and retried when the buffer comes back full; `Statfs` layout matches the 12+ struct (lib_mount.cr:18-43)
- src/freebsd/mount/mount_point.cr:130-133 `remount` only carries the `UPDATABLE` flag subset and passes `MNT_UPDATE`; nullfs refuses it in the kernel
- src/freebsd/mount/api.cr:196-199 `normalize` uses `File.realpath` before comparing mount points (symlinked paths still match the kernel's canonical `f_mntonname`)

## Findings

### FS-10 Mount::Spec accepts no nosuid/noexec defaults and relative `from`
- Severity: info
- Status: fixed
- Where: src/freebsd/mount/spec.cr:29-35, :171-178; mount/api.cr:58-67,161-186
- Class: privilege and sandboxing
- Attacker / precondition: a root caller mounting content or device that an attacker controls (disk image, user directory via nullfs).
- Impact: a `Spec` mounts with whatever flags the caller adds; nothing sets `nosuid`/`noexec`/`nosymfollow` by default, so a nullfs mount of a user-writable directory into a jail root (README example `nullfs("/data", "/jails/web/data")`) exposes setuid binaries unless the caller remembers `nosuid`. `from` is not required to be absolute, so a relative nullfs target is resolved against the process cwd by the kernel. `option(name, ...)` can override the built-in `fstype`/`fspath` pairs because user options are appended (spec.cr:177) and the kernel takes the first match of a name only for some lookups.
- Evidence: spec.cr:33 validates only `path`; no validation of `from`, `type` charset or option names.
- Fix: require absolute `from` for nullfs/unionfs, reserve the names `fstype`, `fspath`, `from`, `errmsg`, and add a `Spec#untrusted` convenience (nosuid, noexec, nosymfollow) or a `safe: true` keyword.
- Control: `Mount::Spec#option` refuses the names `fstype`, `fspath`, `from`, `target`, `errmsg` and empty names; nullfs/unionfs require an absolute `from`; new `Spec#untrusted` sets nosuid, noexec, nosymfollow (src/freebsd/mount/spec.cr). No default flags were changed (opt-in).
- Test: spec/mount/hardening_spec.cr "does not let an option override the built-in nmount names", "requires an absolute source for nullfs and unionfs", "has an untrusted preset ...".
- Residual risk / behaviour change: a nullfs/unionfs `Spec` with a relative source now raises `ArgumentError`. nosuid/noexec are still not on by default.
