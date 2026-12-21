# FreeBSD::ExtAttr

Extended attributes: named `name=value` metadata on files in the `user`
and `system` namespaces, through [extattr(2)], like getextattr(8),
setextattr(8), lsextattr(8) and rmextattr(8).

```crystal
require "freebsd/ext_attr"
```

> **Platform:** FreeBSD only; elsewhere every call raises
> `FreeBSD::ExtAttr::UnsupportedPlatformError`. The `user` namespace works
> for everyone who can read or write the file; `system` is root's.

## Quick start

```crystal
EA = FreeBSD::ExtAttr

EA.set("/data/report.pdf", :user, "mime_type", "application/pdf")
EA.get_string("/data/report.pdf", :user, "mime_type") # => "application/pdf"
EA.get("/data/report.pdf", :user, "blob")             # => Bytes (raises NoAttributeError)
EA.get?("/data/report.pdf", :user, "blob")            # => nil
EA.list("/data/report.pdf", :user)                    # => ["mime_type"]
EA.all("/data/report.pdf", :user)                     # => {"mime_type" => Bytes[...]}
EA.has?("/data/report.pdf", :user, "mime_type")       # => true
EA.delete("/data/report.pdf", :user, "mime_type")     # delete? returns false instead of raising

File.open("/data/report.pdf") { |f| EA.get(f, :user, "mime_type") }  # the _fd calls
EA.get("/data/link", :user, "k", follow: true)                       # the _file calls
```

A path is **not** followed through a symlink in its last component: every
path call uses the `_link` variants (`extattr_*_link`), which act on the link
itself (and the `user` namespace refuses that, so a planted symlink cannot
redirect a write). Pass `follow: true` to act on the file the link points
to, only for a path you trust.

Every call takes a `String`, a `Path` or an open `IO::FileDescriptor`.
Values are bytes (`set` also takes a `String`; `get_string` decodes
UTF-8). `get` reads the size first and again if the value grew in
between, so you never get a truncated value. `ExtAttr.parse_list` decodes
the length-prefixed list format extattr_list(2) returns.

## Errors

| Error | When |
| --- | --- |
| `NoAttributeError` | the file has no such attribute (ENOATTR, errno 87) |
| `NotFoundError` | no such file |
| `PermissionError` | no access; `system` needs root |
| `ReadOnlyError` | read-only mount |
| `NotSupportedError` | the file system keeps no extended attributes |
| `InvalidError` | empty, `/` or over-long (255) name |
| `TooBigError` | the value does not fit |

## File system notes

- ZFS keeps `user` attributes as xattrs of any file type, including
  symlinks (`follow: false` works); UFS2 has them built in, and only on
  regular files and directories.
- The `system` namespace holds what the kernel uses (UFS keeps its ACLs
  there as `posix1e.acl_access`, `nfs4.acl`): `FreeBSD::ACL` is the
  typed way to those.
- Attribute names are limited to 255 bytes; value limits depend on the
  file system.

[extattr(2)]: https://man.freebsd.org/extattr/2

## Untrusted trees

The path forms resolve the path again on every call, so a symlink swapped in between two calls
changes what they act on. For a tree you do not trust (a mounted guest disk, a jail root, a
directory other users can write to) open the file once, confined below the root and without
following a symlink, and use the descriptor form:

```crystal
file = FreeBSD::SafeFS.open_beneath("/mnt/guest", "etc/rc.conf")
begin
  FreeBSD::ExtAttr.get(file, :user, "note")
ensure
  file.close
end
```

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
