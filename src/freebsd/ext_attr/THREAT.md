# ext_attr: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Also affected

Findings recorded under another module that touch this one:

- FS-7 (low, partly-fixed): Path-based operations follow symlinks by default and use check-then-use (ACL, ExtAttr, FileFlags, Mount, Devfs) (see [THREAT.md](../../../THREAT.md))
- FS-8 (low, fixed): Embedded NUL bytes silently truncate strings passed to C (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- src/freebsd/ext_attr/api.cr:143-154 `parse_list` bounds-checks each length byte against the buffer; api.cr:46-59,115-123 size query + read loops handle growth between calls (no silent truncation)
