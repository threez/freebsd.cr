# acl: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| FS-12 | info | fixed | Kernel/library-supplied counts and nested nvlists are trusted without limits |

## Also affected

Findings recorded under another module that touch this one:

- FS-7 (low, partly-fixed): Path-based operations follow symlinks by default and use check-then-use (ACL, ExtAttr, FileFlags, Mount, Devfs) (see [THREAT.md](../../../THREAT.md))
- FS-8 (low, fixed): Embedded NUL bytes silently truncate strings passed to C (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- src/freebsd/acl/list.cr:153 an ACL longer than 254 entries is refused before the fixed-size `acl_init` buffer is filled; acl/api.cr:140 `from_mode` masks to 0o777
- src/freebsd/acl/list.cr:152-173 the `acl_t` is freed in `ensure`; list.cr:199-203 `read_free` frees in `ensure`
- src/freebsd/acl/api.cr:3 and ext_attr/api.cr:30 targets can be an open `IO::FileDescriptor`, and `follow: false` variants (acl_*_link_np, extattr_*_link) exist for every call
- src/freebsd/acl/lib_acl.cr:6-27 struct layout checked against /usr/include/sys/acl.h (254 entries, `acl_cnt`, `acl_spare[4]`)

## Findings

### FS-12 Kernel/library-supplied counts and nested nvlists are trusted without limits
- Severity: info
- Status: fixed
- Where: src/freebsd/acl/list.cr:182-194 (`cnt` used as loop bound over a 254-entry array); src/freebsd/zfs/library.cr:141 (`String.new(str)` on a possibly NULL string), :189-249 (recursive `NvList.value`, arrays sized by `count`), pool.cr:441 (recursive `Vdev.from`)
- Class: memory safety / resource exhaustion
- Attacker / precondition: only a malicious or buggy libc/libzfs/kernel; in practice pool configs read from a crafted disk are parsed by libzfs first.
- Impact: `Native.read` indexes `natives[index]` for `acl.value.cnt` entries without capping at `ACL_MAX_ENTRIES` (OOB read if `cnt > 254`); `NvList#each` passes a possibly NULL `nvpair_value_string` result to `String.new` (crash); events and channel-program results are converted recursively without a depth limit (deep nesting only from the kernel, bounded by the kernel's nvlist size limits).
- Evidence: lines above; none of these paths clamp.
- Fix: `cnt = {acl.value.cnt, ACL_MAX_ENTRIES}.min`; check `str.null?` in `NvList#each`; pass a depth counter to `NvList.value`.
- Control: ACL `Native.read` caps the entry count at 254 (`ACL_MAX_ENTRIES`); `NvList#each`, `NvList.value` and string arrays treat a NULL string as nil; `NvList#to_h` takes a depth and raises `ZFS::Error` below 32 levels (`MAX_DEPTH`) (src/freebsd/acl/list.cr, zfs/library.cr).
- Test: spec/acl/hardening_spec.cr "never reads more entries than the struct holds" (forged count 100000). No spec for the depth limit (needs a crafted nvlist).
- Residual risk / behaviour change: a pool event or channel-program result nested more than 32 levels now raises.
