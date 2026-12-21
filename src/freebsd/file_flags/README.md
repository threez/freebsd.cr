# FreeBSD::FileFlags

File flags: `schg`, `uchg`, `nodump`, `uappnd`, … the bits that
[chflags(1)] sets and `ls -lo` shows, through [chflags(2)], `lchflags` and
`fchflags`, with the keyword names of [strtofflags(3)] and
[fflagstostr(3)].

```crystal
require "freebsd/file_flags"
```

> **Platform:** FreeBSD only for files; the keyword parsing (`parse`,
> `Flag#to_s`) is pure Crystal. Elsewhere file calls raise
> `FreeBSD::FileFlags::UnsupportedPlatformError`.

## Quick start

```crystal
FF = FreeBSD::FileFlags

FF.get("/etc/passwd")                       # => Flag[...]; to_s is "schg" etc.
FF.add("/data/keep", :user_immutable)       # chflags uchg
FF.modify("/data/keep", "nouchg,nodump")    # chflags syntax, on the current flags
FF.set("/data/keep", FF::Flag::None)        # exactly these flags (chflags 0)
FF.get("/data/link")                        # the symlink itself (lstat / lchflags)
FF.get("/data/link", follow: true)          # what the link points at (stat)
File.open("/data/keep") { |f| FF.add(f, :no_dump) }  # fchflags
```

A path is **not** followed through a symlink in its last component by
default (`follow: false`: `lstat`/`lchflags`, and `O_NOFOLLOW` for the
read-modify-write of `add`, `remove`, `modify`, `change`), so a planted link
cannot redirect a flag change; pass `follow: true` to act on the target of
a link you trust.

## Flags

`FileFlags::Flag` is a flags enum of `st_flags`. The `UF_*` flags can be
changed by the owner, the `SF_*` flags by root at securelevel 0 or below
(`Flag#system_flags?`):

| Keyword | `Flag` | Meaning |
| --- | --- | --- |
| `nodump` | `NoDump` | skipped by dump(8) |
| `uchg` | `UserImmutable` | may not be changed |
| `uappnd` | `UserAppend` | writes may only append |
| `uunlnk` | `UserNoUnlink` | may not be removed or renamed |
| `opaque` | `Opaque` | union mount directory hides the lower one |
| `uarch`, `hidden`, `rdonly`, `system`, `sparse`, `offline`, `reparse` | `UserArchive`, `Hidden`, `ReadOnly`, `System`, `Sparse`, `Offline`, `Reparse` | DOS/Windows attributes (SMB, ZFS) |
| `schg` | `SysImmutable` | immutable, also for root, until the securelevel drops |
| `sappnd` | `SysAppend` | append only |
| `sunlnk` | `SysNoUnlink` | no remove or rename |
| `arch` | `SysArchived` | archived |
| `snapshot` | `Snapshot` | a snapshot inode; set by the file system |

`Flag#to_s` writes the keywords like fflagstostr(3) (same order), and
`FileFlags.parse("nouchg,dump,schange")` returns a `Change` (`set`,
`clear`) like strtofflags(3), with its aliases. The tables are checked
against libc in the specs. `modify` takes the chflags(1) syntax: keywords
(a `no` prefix or `dump` clears) applied to the current flags, or an
octal number that replaces them.

## Errors

| Error | When |
| --- | --- |
| `NotFoundError` | no such file |
| `PermissionError` | not the owner, or not root for a system flag |
| `SecurelevelError` (a `PermissionError`, has `securelevel`) | root is refused because the kernel's securelevel is above 0: the system flags can no longer be set or cleared, and a file that has them can no longer be changed |
| `ReadOnlyError` | read-only mount |
| `NotSupportedError` | the file system does not keep that flag |
| `InvalidError` | unknown keyword |

`FileFlags.securelevel` reads `kern.securelevel`.

## File system quirks

- ZFS (OpenZFS on FreeBSD) marks every new and every changed file `uarch`
  (the DOS archive bit) by itself, also after `chflags 0`: compare flags
  with that bit masked out.
- ZFS on a jailed dataset (as observed on a FreeBSD 15.2 jail) refuses `uchg`, `uappnd` and `uunlnk`, and `lchflags` on a
  symlink, with `EOPNOTSUPP` (`NotSupportedError`); `nodump` and the DOS
  bits work. Specs skip (pending) what the file system refuses; the root specs
  cover the system flags.

[chflags(1)]: https://man.freebsd.org/chflags/1
[chflags(2)]: https://man.freebsd.org/chflags/2
[strtofflags(3)]: https://man.freebsd.org/strtofflags/3
[fflagstostr(3)]: https://man.freebsd.org/fflagstostr/3

## Untrusted trees

The path forms resolve the path again on every call, so a symlink swapped in between two calls
changes what they act on. For a tree you do not trust (a mounted guest disk, a jail root, a
directory other users can write to) open the file once, confined below the root and without
following a symlink, and use the descriptor form:

```crystal
file = FreeBSD::SafeFS.open_beneath("/mnt/guest", "etc/rc.conf")
begin
  FreeBSD::FileFlags.get(file)
ensure
  file.close
end
```

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
