# FreeBSD::BE

ZFS boot environments over libbe(3) (`/usr/include/be.h`, `/lib/libbe.so.1`),
the library behind bectl(8): list, create, activate, mount, rename and
destroy.

```crystal
require "freebsd/be"
```

> **Platform:** FreeBSD. On other platforms the shard compiles, and calls
> raise `FreeBSD::BE::UnsupportedPlatformError`. libbe needs root (it uses
> /dev/zfs) and a host that booted from a ZFS boot environment
> (`zroot/ROOT/<name>`); otherwise `BE.open` raises `NoPoolError`.

## Opening

```crystal
FreeBSD::BE.open do |be|          # the BE root of the running system
  be.root                         # => "zroot/ROOT"
  be.active_name                  # => "default"
  be.nextboot_name                # => "default"
end

be = FreeBSD::BE.open("tank/ROOT") # another BE root; close it yourself
be.close
```

A BE root is a dataset (`zroot/ROOT`) whose children are boot environments:
file systems with `mountpoint=/` and `canmount=noauto`.

## Listing

```crystal
be.list.each { |entry| puts entry }
# default NR / 3.2G 2025-03-01 10:00
# pre-upgrade - / 1.1M 2025-06-12 08:30

entry = be["pre-upgrade"]
entry.flags            # "N" now, "R" on reboot, "NR" both, "-" neither (bectl's Active)
entry.used             # bytes, also used_by_dataset, used_by_snapshots, referenced
entry.created          # Time
entry.origin           # "zroot/ROOT/default@2025-06-12-08:30:00-0"
entry.mounted          # mount point while mounted, else nil
be.snapshots("default")
be.exists?("x")
```

## Create, snapshot

```crystal
be.create("pre-upgrade")                          # clone of the running BE
be.create("test", from: "pre-upgrade")            # clone of another BE
be.create("old", from: "default@2025-01-01")      # a snapshot (also snapshot:)
be.create("flat", snapshot: "default@a", depth: 0) # no child datasets
be.create("blank", empty: true)

be.snapshot("default", "before-patch")            # => "zroot/ROOT/default@before-patch"
be.snapshot("default", recursive: true)           # date-based name
```

Names: letters, digits, `-`, `_`, `.` (`FreeBSD::BE.valid_name?`, pure Crystal).

## Activate

```crystal
be.activate("pre-upgrade")                  # next boot and onwards (pool bootfs)
be.activate("pre-upgrade", temporary: true) # next boot only (boot once)
be.deactivate("pre-upgrade", temporary: true)  # drop the boot-once setting
be.deactivate("pre-upgrade")                # canmount=noauto
```

## Mount, jail root

```crystal
path = be.mount("pre-upgrade")            # fresh directory below $TMPDIR
be.mount("pre-upgrade", at: "/mnt", deep: true)  # with child datasets
be.mounted_at("/mnt")                     # => Entry?
be.unmount("pre-upgrade")

# Patch a BE, or run a jail from it:
be.with_mounted("pre-upgrade") do |root|
  File.write(File.join(root, "etc/motd"), "upgraded\n")
  jail = FreeBSD::Jail.create(name: "be-test", path: root, persist: true)
  # … jail.remove …
end
```

`with_mounted` unmounts normally and raises if the mount is busy; it only
forces the unmount when the block itself raised (`force_unmount: true` forces
it always). Every method that takes a BE name checks it (`InvalidNameError`
for `/`, `@`, `..`, NUL ...); `create(snapshot:)` accepts `name@snap` or a
full snapshot path only below the BE root. `import` applies the stream like
`zfs receive`: use streams you made yourself.

## Rename, destroy, export

```crystal
be.rename("pre-upgrade", "upgraded")
be.destroy("upgraded")                       # not the running BE (ActiveError)
be.destroy("upgraded", force: true, origin: true) # also if mounted, plus its origin snapshot
File.open("be.zfs", "w") { |io| be.export("default", io) }
File.open("be.zfs") { |io| be.import("copy", io) }
```

## Errors

All derive from `FreeBSD::BE::Error` (`#op`, `#code` = libbe's `BE_ERR_*`):
`InvalidNameError`, `ExistsError`, `NotFoundError`, `PermissionError`,
`ActiveError`, `MountedError`, `NotMountedError`, `PathError`,
`NoPoolError`, `OriginError`, `ZfsError`. Messages carry libbe's own
description.

## Notes

- libbe finds the *active* BE from the file system mounted at `/`; with
  another BE root (`BE.open("tank/ROOT")`) `active` flags describe the
  running system, not that root.
- `BE.valid_name?` is pure Crystal because libbe's `be_validate_name`
  dereferences its handle; `Handle#valid_name?` also asks libbe.
- Snapshot names given to `create` without `/` are relative to the BE root
  (`default@snap`); with `/` they are full dataset names.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
