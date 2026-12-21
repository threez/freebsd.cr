# file_flags: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Also affected

Findings recorded under another module that touch this one:

- FS-7 (low, partly-fixed): Path-based operations follow symlinks by default and use check-then-use (ACL, ExtAttr, FileFlags, Mount, Devfs) (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- src/freebsd/file_flags/api.cr:72,82 `lchflags` and `fchflags` variants exist; api.cr:102 octal form is anchored `\A[0-7]+\z`; api.cr:26-35 unknown keywords raise
- src/freebsd/file_flags/api.cr:136-150 securelevel refusal (EPERM for root) is reported as `SecurelevelError` instead of failing silently
