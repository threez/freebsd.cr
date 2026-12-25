# FreeBSD::Mount

Mount and unmount filesystems and list what is mounted, through
[nmount(2)], [unmount(2)] and [getfsstat(2)] in libc. The constructors
cover what jails and VMs need (nullfs, tmpfs, devfs, procfs, fdescfs), and
`Mount.mount` takes any other filesystem by name.

```crystal
require "freebsd/mount"
```

> **Platform:** FreeBSD only; elsewhere every call raises
> `FreeBSD::Mount::UnsupportedPlatformError`. Mounting needs root (or
> `vfs.usermount` for some filesystems); listing works for everyone.

## Quick start

```crystal
src = FreeBSD::Mount.nullfs("/usr/src", "/jails/build/usr/src", read_only: true)
FreeBSD::Mount.tmpfs("/jails/build/tmp", size: "1g", mode: 0o1777)
FreeBSD::Mount.devfs("/jails/build/dev", ruleset: 4)
FreeBSD::Mount.procfs("/jails/build/proc")

FreeBSD::Mount.all                  # => [#<MountPoint zroot/ROOT/default on / (zfs)>, ...]
FreeBSD::Mount.find("/jails/build/tmp").try &.total_bytes
FreeBSD::Mount.of("/etc/rc.conf")   # the filesystem holding a path, like df(1)

src = src.remount(read_only: false) # mount -u -o rw
src.unmount
FreeBSD::Mount.unmount("/jails/build/dev", force: true)
```

## Mounting

Each constructor takes the filesystem's own settings as named arguments and
a block for the rest (`Mount::Spec`):

| Constructor | Filesystem |
| --- | --- |
| `nullfs(from, path, read_only: false)` | nullfs(5): directory `from` again at `path` |
| `tmpfs(path, size:, mode:, uid:, gid:, inodes:)` | tmpfs(5); `size` in bytes or `"512m"` |
| `devfs(path, ruleset:)` | devfs(5), filtered by a devfs.rules(5) ruleset |
| `procfs(path)` / `fdescfs(path)` | procfs(5) / fdescfs(5) |
| `mount(type, path, from:) { … }` | anything else (`:linprocfs`, `:unionfs`, `:ufs`, …) |

Block directives, for every filesystem:

| Directive | Effect |
| --- | --- |
| `read_only`, `nosuid`, `noexec`, `noatime`, `nosymfollow` | the mount flags of the same name |
| `synchronous`, `async`, `union` | the same |
| `nocover` | refuse to mount over another mount point |
| `emptydir` | refuse a mount point that is not empty |
| `option "name", value` | a filesystem option, as `mount -o name=value` passes it (not `fstype`, `fspath`, `from`, `target`, `errmsg`) |
| `untrusted` | `nosuid`, `noexec` and `nosymfollow`: use it for a user-writable directory or a disk image; nothing sets them by default |

NUL bytes in any string raise `ArgumentError`, and the source of a nullfs or
unionfs must be an absolute path. `Mount.with` only unmounts the file system it
mounted (it compares the `fsid`).

```crystal
FreeBSD::Mount.mount(:unionfs, "/jails/web", from: "/jails/overlays/web") do
  option "copymode", "transparent"
  noatime
end
```

Kernel failures carry the kernel's own message (nmount(2) `errmsg`) and map
to `PermissionError`, `NotFoundError` (mount point or source missing, or not
mounted), `BusyError`, `InvalidError` (a bad option) and `UnknownTypeError`
(no such filesystem and no module for it), `NotSupportedError` (the
filesystem cannot do that, e.g. remount a nullfs).

`Mount.with(spec) { |mount_point| … }` mounts for the length of a block. It
unmounts when the block ends, retrying for a moment if the filesystem is
still busy and then forcing it.

## Mount points

`MountPoint` describes a mounted filesystem: `type`, `from`, `path`,
`flags` (`Mount::Flags`, e.g. `read_only?`, `no_suid?`, `local?`), `fsid`,
`owner`, block and file counts, and `total_bytes` / `free_bytes` /
`available_bytes`. `#unmount(force:)` unmounts what is on its path,
`#unmount_by_fsid(force:)` exactly this file system, without looking up the
path (use it when somebody else can change the directories above), and
`#remount(read_only:)` switches it between read-only and read-write,
keeping its other flags, on filesystems that support updates (ufs, tmpfs,
zfs; nullfs raises `NotSupportedError`).

## Jails

A jail spec takes mounts next to its parameters. Their paths are inside the
jail (below its `path`). They are mounted in order before the jail is
created, unmounted again if creating it fails, and an ephemeral jail
(`Jail.with`) unmounts them when it ends:

```crystal
spec = FreeBSD::Jail.spec("build") do
  path "/jails/build"
  mount "/usr/src", read_only: true          # nullfs, same path inside
  mount "/data/build", at: "/var/db"         # nullfs elsewhere
  mount_tmpfs size: "2g"                     # /tmp, mode 1777
  mount_devfs                                # /dev, ruleset of devfs_rules or 4
  mount_procfs
  mount FreeBSD::Mount::Spec.fdescfs("/dev/fd")
end
FreeBSD::Jail.with(spec) { |jail| jail.run("make", ["-C", "/usr/src"]) }

jail = spec.create  # a persistent jail keeps its mounts…
jail.remove
spec.unmount        # …until you unmount them
```

## fstab

`require "freebsd/fstab"` reads, edits and writes `/etc/fstab` (typed
entries, comments kept, atomic write), see [FreeBSD::Fstab](../fstab/README.md).
Its entries map onto the calls above:

```crystal
FreeBSD::Fstab.read.mountable.each do |entry|
  next if FreeBSD::Mount.find(entry.file)
  FreeBSD::Mount.mount(entry.vfstype, entry.file, from: entry.spec) do
    read_only if entry.read_only?
  end
end
```

## Not covered

- Mounting from fstab (`mount -a`) and mount(8)'s option aliases; parsing
  and writing fstab(5) is [`FreeBSD::Fstab`](../fstab/README.md).
- Exports (NFS `export` options) and `MNT_UPDATE` beyond read-only /
  read-write.

[nmount(2)]: https://man.freebsd.org/nmount/2
[unmount(2)]: https://man.freebsd.org/unmount/2
[getfsstat(2)]: https://man.freebsd.org/getfsstat/2

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
