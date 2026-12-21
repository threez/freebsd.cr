# FreeBSD::ACL

Access control lists through [acl(3)]: NFSv4 ACLs (ZFS, NFS, UFS with
`nfsv4acls`) and POSIX.1e ACLs (UFS with `acls`), read and written as typed
entries, with the text forms of getfacl(1) and setfacl(1).

```crystal
require "freebsd/acl"
```

> **Platform:** FreeBSD only; elsewhere every call raises
> `FreeBSD::ACL::UnsupportedPlatformError`. Reading needs read access;
> setting needs to own the file (or root). The file system must have ACLs
> enabled, otherwise `NotSupportedError`.

## Quick start

```crystal
acl = FreeBSD::ACL.get("/tank/share")      # NFSv4 here; POSIX.1e access ACL on UFS
puts acl.to_text                           # compact, like getfacl
puts acl.to_text(verbose: true)            # read_data/write_data/...
acl.trivial?                               # true: says no more than the mode bits

inherit = FreeBSD::ACL::EntryFlags::FileInherit | FreeBSD::ACL::EntryFlags::DirectoryInherit
acl.entries.insert(0, FreeBSD::ACL::Entry.nfs4(:allow, :user,
  FreeBSD::ACL::Permission.modify_set, id: 1001, flags: inherit))
FreeBSD::ACL.set("/tank/share", acl)       # acl_set_file
FreeBSD::ACL.extended?("/tank/share")      # true
FreeBSD::ACL.delete("/tank/share")         # back to the trivial ACL

FreeBSD::ACL.parse("owner@:rwxp::allow,user:alice:r:fd:allow,everyone@:r-x---::allow")
FreeBSD::ACL.parse("user::rw-,user:alice:r--,group::r--,mask::r--,other::---")
FreeBSD::ACL.from_mode(0o640)              # POSIX.1e ACL for a mode
```

## Entries

`ACL::List` holds `entries : Array(Entry)` and the `brand` (`Nfs4`,
`Posix`). `Entry` is `struct acl_entry`: `tag` (`UserObj` = `owner@`,
`User`, `GroupObj` = `group@`, `Group`, `Mask`, `Other`, `Everyone`),
`permissions`, `id` (uid or gid of `User` and `Group` entries, else nil),
and for NFSv4 `type` (`Allow`, `Deny`, `Audit`, `Alarm`) and `flags`
(`FileInherit`, `DirectoryInherit`, `NoPropagateInherit`, `InheritOnly`,
`SuccessfulAccess`, `FailedAccess`, `Inherited`).

`Permission` is one flags enum: `Read`, `Write` and `Execute` for POSIX.1e;
`ReadData`, `WriteData`, `AppendData`, `Execute`, `DeleteChild`, `Delete`,
`ReadAttributes`, `WriteAttributes`, `ReadNamedAttrs`, `WriteNamedAttrs`,
`ReadAcl`, `WriteAcl`, `WriteOwner` and `Synchronize` for NFSv4, with the
sets `Permission.full_set`, `modify_set`, `read_set` and `write_set`.
`Entry.posix(tag, perms, id:)` and `Entry.nfs4(type, tag, perms, id:,
flags:)` build entries; `Entry#permission_letters` and `#flag_letters` give
the `rwxpDdaARWcCos` / `fdniSFI` letters of the compact text.

NFSv4 entries are evaluated in order. `ACL.set` takes the entries as they
are; for POSIX.1e the kernel wants the canonical order (user_obj, users,
group_obj, groups, mask, other), which `ACL.parse` produces.

## Reading and writing

| Call | libc |
| --- | --- |
| `ACL.get(target, type = nil, follow: false)` | `acl_get_file`, `acl_get_link_np`, `acl_get_fd_np` |
| `ACL.set(target, list, type = nil)` | `acl_set_file`, `acl_set_link_np`, `acl_set_fd_np` |
| `ACL.delete(target, type = nil)` | `acl_delete_*_np`; for NFSv4, sets the trivial ACL (the kernel has no delete) |
| `ACL.extended?(path)` | `acl_extended_file_np` |
| `ACL.nfs4?(target)` / `posix1e?` / `supported_types` | `pathconf(_PC_ACL_NFS4 / _PC_ACL_EXTENDED)` |

A path is **not** followed through a symlink in its last component by
default (`follow: false` on `get`, `set`, `delete`, `extended?`: the `_link_np`
and `nofollow` calls); pass `follow: true` to act on what a link you trust
points at.

*target* is a path or an open file; `type` is `Type::Nfs4`, `Access` or
`Default` (the POSIX.1e default ACL of a directory, inherited by new
files), by default what the file system keeps. `get?` returns nil where it
keeps none of that type.

## Text and conversions

`List#to_text(verbose:, numeric_ids:, append_id:)` and `ACL.parse(text)`
are `acl_to_text_np` and `acl_from_text`, so they use libc's exact
formats and resolve names through the user and group databases (and so are
not thread safe, as acl_to_text(3) notes). `List#trivial?`, `#mode`
(the mode a POSIX.1e ACL equals), `#strip` and `#with_calculated_mask`
wrap `acl_is_trivial_np`, `acl_equiv_mode_np`, `acl_strip_np` and
`acl_calc_mask`; `List#valid?` is `acl_valid` for POSIX.1e only.

## Errors

| Error | When |
| --- | --- |
| `NotFoundError` | no such file |
| `PermissionError` | not the owner or root |
| `ReadOnlyError` | read-only mount |
| `NotSupportedError` | the file system keeps no ACL of that type (a POSIX.1e ACL on ZFS, an NFSv4 one on UFS, ACLs not enabled), or `valid?` on an NFSv4 list |
| `InvalidError` | a malformed ACL or text; for NFSv4 also e.g. inheritance flags on a regular file |

## Quirks

- The kernel answers `EINVAL` both for "this file system keeps no ACL of
  that type" and for a malformed ACL; the bindings ask `pathconf` to tell
  them apart.
- libc cannot validate NFSv4 ACLs (`acl_valid` fails for any of them and
  `acl_valid_file_np` gives `EOPNOTSUPP` on ZFS): the kernel checks when
  you set one.
- `acl_delete_file_np` fails with `EINVAL` for NFSv4 ACLs on ZFS; `delete`
  sets the trivial ACL instead.
- libc's `acl_t` is a pointer to the structure `<sys/acl.h>` documents
  under `_ACL_PRIVATE`; the bindings mirror it to move entries in and out
  in one copy.
- `acl_from_text` leaves id 0 in entries without an id; `Entry#id` is nil
  for them.

[acl(3)]: https://man.freebsd.org/acl/3

## Untrusted trees

The path forms resolve the path again on every call, so a symlink swapped in between two calls
changes what they act on. For a tree you do not trust (a mounted guest disk, a jail root, a
directory other users can write to) open the file once, confined below the root and without
following a symlink, and use the descriptor form:

```crystal
file = FreeBSD::SafeFS.open_beneath("/mnt/guest", "etc/rc.conf")
begin
  FreeBSD::ACL.get(file)
ensure
  file.close
end
```

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
