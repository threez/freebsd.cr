# FreeBSD::ZFS

Manage ZFS datasets, snapshots and pools from Crystal, on top of
[libzfs], the library behind zfs(8) and zpool(8) in the FreeBSD base
system.

```crystal
require "freebsd/zfs"
```

> **Platform:** FreeBSD only. `FreeBSD::ZFS::SUPPORTED` reports whether
> libzfs is available. On other platforms every call raises
> `FreeBSD::ZFS::UnsupportedPlatformError`. `FreeBSD::ZFS.available?` tells
> whether the zfs kernel module can be reached (e.g. not from inside a jail
> without ZFS access).

Property names and values use zfs(8) syntax (`"compression"`, `"10G"`,
`"lz4"`, `"com.example:role"`). libzfs parses and validates them before
anything changes. Errors carry zfs(8)'s own messages, such as
`cannot create 'tank/a/b': parent does not exist`.

Most changes need root or a `zfs allow` delegation. Reading works for
anyone who can open `/dev/zfs`.

## Quick start

```crystal
require "freebsd/zfs"

www = FreeBSD::ZFS.create "tank/www" do
  mountpoint "/www"
  compression :zstd
  quota "10G"
  atime false
  user "com.example:role", "web"
end

www["compression"]              # => "zstd"
www.get("quota", parsable: true) # => "10737418240"
www.int("used")                 # => 98304
www.property("atime")           # => Property(value: "off", source: Local)
www.mounted_at                  # => "/www"

snap = www.snapshot("before-deploy")
# … deploy …
www.rollback(snap)              # or snap.rollback

www.update { quota "20G" }
www.inherit("compression")
www.destroy(recursive: true)
```

## Datasets

`FreeBSD::ZFS.open(name)` returns a `Filesystem`, `Volume` or `Snapshot`.
`open?` returns nil instead of raising `NotFoundError`. `filesystem`,
`volume` and `snapshot!` additionally check the type.

```crystal
FreeBSD::ZFS.roots                       # root filesystem of every pool
FreeBSD::ZFS.list("zroot/usr")           # like `zfs list -r`, depth-first
FreeBSD::ZFS.list(snapshots: true)       # like `zfs list -t all`
FreeBSD::ZFS.exists?("tank/www")         # => true

fs = FreeBSD::ZFS.filesystem("tank/www")
fs.children                              # direct child filesystems/volumes
fs.descendants                           # all of them, in name order
fs.snapshots                             # oldest first
fs.parent                                # => #<FreeBSD::ZFS::Filesystem tank>
fs.pool                                  # => #<FreeBSD::ZFS::Pool tank>
```

A dataset object wraps a libzfs handle, which caches properties when it is
opened and refreshes them after every change made through it. Call
`#reload` to see changes made elsewhere. `#close` releases the handle early.

### Properties

| Call | Returns |
|---|---|
| `ds["name"]` / `ds.get("name")` | the value as `zfs get` prints it (`get` returns nil if unset) |
| `ds.get("name", parsable: true)` | raw numbers, like `zfs get -p` |
| `ds.int("name")` | numeric value as `UInt64` |
| `ds.property("name")` | `Property` with `value`, `source` (`Local`, `Inherited`, `Default`, `Received`, `Temporary`, `None`) and `inherited_from` |
| `ds.properties` | every property that has a value, plus user properties (`zfs get all`) |
| `ds.user_properties` | only `module:property` user properties |

User properties (`com.example:role`), `userquota@user`, `userused@user`
and `written@snap` work wherever a name is accepted. Typed helpers:
`used`, `available`, `referenced`, `created_at`, `guid`, `createtxg`,
`mountpoint`, `origin`.

Setting properties: `ds.set("compression", :lz4)`,
`ds.update(quota: "10G", atime: false)`, or the DSL `ds.update { … }`.
All properties in one update are validated before any is applied.
`ds.inherit("name")` clears a local value (`received: true` for
`zfs inherit -S`).

### The property DSL

`ZFS.create`, `ZFS.create_volume`, `Dataset#update`, `Container#snapshot`,
`Snapshot#clone` and the `filesystem` block of `Pool.create` take a block
of `Properties` directives:

```crystal
FreeBSD::ZFS.create "tank/db", parents: true do
  mountpoint "/var/db/postgres"   # or :none / :legacy
  canmount :noauto                # true / false / :noauto
  recordsize "16K"
  compression :lz4                # true, false, :zstd, "zstd-19", "gzip-9", …
  logbias :throughput
  primarycache :metadata
  sync :standard
  quota "100G"                    # sizes as "10G" or bytes, or :none
  reservation "10G"
  atime false
  exec false
  setuid false
  xattr :sa
  snapdir :hidden
  jailed                          # may be delegated to a jail
  casesensitivity :sensitive      # create-only properties work too
  user "com.example:backup", "daily"
  prop "dnodesize", "auto"        # anything without its own directive
end
```

`FreeBSD::ZFS.properties { … }` builds a `Properties` without applying it.
Plain hashes and named tuples work everywhere a DSL block does.

### Lifecycle

```crystal
FreeBSD::ZFS.create("tank/a/b/c", parents: true, mount: false)
FreeBSD::ZFS.create_volume("tank/vm0", "20G", sparse: true) { volblocksize "16K" }

fs.mount                         # or fs.mount("ro,noexec") with temporary options
fs.unmount(force: true)
fs.rename("tank/www-old")        # the object follows the new name
fs.destroy                       # raises BusyError if it has children/snapshots
fs.destroy(recursive: true)      # children and snapshots too (zfs destroy -r)
```

New filesystems are mounted when `canmount=on` and the mountpoint is a
path, just as `zfs create` does. Pass `mount: false` to skip it, like
`-u`.

## Snapshots

```crystal
snap = fs.snapshot("daily")                   # tank/www@daily
fs.snapshot("all", recursive: true)           # atomically across the tree
FreeBSD::ZFS.snapshot("tank/www@manual") { user "com.example:why", "upgrade" }

snap.dataset_name                             # => "tank/www"
snap.created_at

fs.rollback(snap)                             # latest snapshot only (BusyError otherwise)
fs.rollback("weekly", destroy_newer: true)    # zfs rollback -r

clone = snap.clone("tank/www-test") { mountpoint "/www-test" }
clone.as(FreeBSD::ZFS::Filesystem).promote

snap.hold("backup")                           # zfs hold
snap.holds                                    # => {"backup" => 2026-12-13 10:00:00 UTC}
snap.release("backup")
FreeBSD::ZFS.destroy(snap.name, defer: true)  # zfs destroy -d
```

### Send and receive

```crystal
File.open("/backup/www.zfs", "w") { |f| snap.send(f) }
File.open("/backup/www-incr.zfs", "w") { |f| newer.send(f, from: "@daily", compressed: true) }

File.open("/backup/www.zfs") { |f| FreeBSD::ZFS.receive("tank/restore", f, trusted_stream: true) }
File.open("/backup/www-incr.zfs") { |f| FreeBSD::ZFS.receive("tank/restore", f, force: true, trusted_stream: true) }
```

A stream is input from whoever made it: it carries `mountpoint`, `setuid`,
`devices`, `canmount` ... and libzfs applies them and mounts the result,
like `zfs receive` without `-u`. So `receive` treats a stream as untrusted
unless you say `trusted_stream: true` (your own backups): nothing is mounted,
`mountpoint`, `sharenfs`, `sharesmb` and `jailed` of the stream are ignored
(`-x`; `exclude:` adds more) and `setuid`/`devices` are forced off (`-o`; your
`properties:` win). Mount it afterwards with `Filesystem#mount` once you have
looked at it. `FreeBSD::ZFS.receive_plan` shows what a call would pass to
libzfs.

The stream goes straight from the kernel to the file descriptor, so the
`IO` must be a `File`, a pipe end or a socket. The call blocks the calling
thread until the stream is complete. The streams are ordinary `zfs send`
streams that zfs(8) can read and write. Flags: `large_blocks`, `embed`,
`compressed`, `raw` (send), and `force`, `mount`, `resumable`,
`properties`, `exclude`, `trusted_stream` (receive).

### Bookmarks

A bookmark keeps the point in time of a snapshot after the snapshot is
gone, so it can still be the base of an incremental send.

```crystal
mark = snap.bookmark("daily")          # tank/www#daily
snap.destroy
File.open("/backup/incr.zfs", "w") { |f| newer.send(f, from: "#daily") }
fs.bookmarks                           # => [#<FreeBSD::ZFS::Bookmark tank/www#daily>]
FreeBSD::ZFS.bookmark("tank/www#copy", mark.name)
mark.destroy
```

`ZFS.bookmark(hash)` and `ZFS.destroy_bookmarks` create and destroy
several at once, atomically (`lzc_bookmark`, `lzc_destroy_bookmarks`).

## Channel programs

`ZFS.program` runs a Lua channel program in the kernel, atomically in one
transaction group, like `zfs program`. Arguments arrive as `argv`; what the
script returns comes back as `NvValue` (tables become hashes).

```crystal
FreeBSD::ZFS.program("tank", <<-LUA, ["tank/www"])
  args = ...
  for snap in zfs.list.snapshots(args["argv"][1]) do
    zfs.sync.destroy(snap)
  end
  LUA

# zfs.get_prop returns the value and its source: keep only the value
FreeBSD::ZFS.program("tank", %(local used = zfs.get_prop("tank/www", "used") return used), sync: false)
```

`sync: false` runs read-only (`zfs program -n`). `instruction_limit` and
`memory_limit` default to zfs(8)'s 10 million instructions and 10 MiB.
Lua errors and exceeded limits raise `ProgramError`.

## Pool events

`ZFS.events` reads the kernel's event log, like `zpool events`: pool and
dataset changes, checksum and I/O errors, scrubs, vdev state changes.

```crystal
FreeBSD::ZFS.events do |events|
  events.to_a.each { |event| puts "#{event.time} #{event.event_class} #{event.pool}" }
end

FreeBSD::ZFS.events(from_end: true) do |events|
  events.each(follow: true) do |event| # like zpool events -f
    alert(event) if event.event_class.starts_with?("ereport.")
  end
end

FreeBSD::ZFS.clear_events               # zpool events -c
```

Each stream has its own position and its own libzfs handle. Following
polls without blocking other fibers; `Events#close` from another fiber
ends it. `Event#attributes` holds every field of the event.

## Templates and clones

`ZFS::Template` packages the golden-image flow: a sparse volume with
`volmode=dev`, filled once, snapshotted (`@golden`) and cloned per machine.

```crystal
tpl = FreeBSD::ZFS::Template.create("tank/tpl/debian", "20G") do |dev|
  File.open("debian.raw") { |img| IO.copy(img, dev) }
end                                   # half-made volumes are destroyed on error
vm = tpl.clone("tank/vm/web1", size: "40G")  # grown, device node ready
tpl.clones                            # => ["tank/vm/web1"]
```

Clones pin their origin snapshot. For volumes:

```crystal
vol.dependents                   # => {"tank/v@s1" => ["tank/c1"], ...}
vol.rollback_blockers("s1")      # cloned snapshots a destroy_newer rollback would destroy
vol.release_dependents           # promote clones until none are left; returns moved snapshots
vol.grow_to("40G")               # InvalidError if smaller (never shrinks)
vol.wait_device(5.seconds)       # /dev/zvol nodes appear asynchronously
snap.pending_delete?             # destroyed with defer: true but still pinned
```

`release_dependents` checks for snapshot name clashes first and raises
`ExistsError` instead of letting `zfs promote` fail halfway.

## Jails

A filesystem with `jailed=on` can be handed to a jail, where it can then be
mounted and managed (`zfs jail`). This works together with
`freebsd/jail`:

```crystal
require "freebsd/jail/all"
require "freebsd/zfs"

data = FreeBSD::ZFS.create("tank/jails/web-data") { jailed; mountpoint "/data" }
jail = FreeBSD::Jail.create("web") { path "/jails/web"; allow :mount, :mount_zfs; enforce_statfs 1 }
data.jail(jail)        # or a jid
data.unjail(jail)
```

## Pools

```crystal
FreeBSD::ZFS::Pool.all.each do |pool|
  puts "#{pool.name} #{pool.health} #{FreeBSD::ZFS.format_size(pool.free)} free"
end

pool = FreeBSD::ZFS::Pool.open("tank")
pool.health          # => "ONLINE"
pool.size; pool.allocated; pool.free; pool.capacity; pool.guid
pool["ashift"]; pool.get("feature@zstd_compress"); pool.properties
pool.set("comment", "main storage")
pool.root            # the root Filesystem

pool.vdevs           # Vdev tree: type, name, path, state, error counters, children
pool.scrub; pool.pause_scrub; pool.stop_scrub
pool.scan            # ScanStatus: function, state, started_at, examined, errors
```

### Creating, exporting and importing

```crystal
pool = FreeBSD::ZFS::Pool.create "tank" do
  mirror "/dev/ada1", "/dev/ada2"   # or vdev / raidz(…, parity: 2)
  mirror "/dev/ada3", "/dev/ada4"
  log "/dev/nvd0", "/dev/nvd1", mirror: true
  cache "/dev/nvd2"
  spare "/dev/ada5"
  ashift 12
  autotrim
  mountpoint "/tank"
  filesystem { compression :lz4; atime false }   # zpool create -O
end

pool.export
FreeBSD::ZFS::Pool.importable(["/dev/gpt"])        # => [Importable(name, guid, state, health)]
pool = FreeBSD::ZFS::Pool.import("tank", ["/dev/gpt"], altroot: "/mnt")
pool.destroy
```

A pool's metadata is input from whoever made the disk: it names the
mountpoint of every dataset. `Pool.import` therefore mounts nothing unless
an `altroot:` confines the datasets (then with `nosuid`, and without writing
the cache file); `mount: true` without `altroot:` raises `ArgumentError`.
`readonly: true` and `properties:` pass import properties (`-o`).
`trusted: true` gives back plain `zpool import` for your own pools.
`Pool.create` refuses a device that carries another pool's label
(`BusyError`; `force: true` skips it), a block device that is a mount source or
active swap (also by its partition parent or child, `ada0` / `ada0p2` /
`ada0p2.eli`), and a device name with `..`. Regular files skip the mount and
swap check; a member of an unrelated-named GEOM provider (`mirror/gm0`) is not
detected.

A device is a disk (`/dev/ada1`, or just `ada1`) or an absolute path to a
pre-allocated regular file. File-backed pools are handy for tests and
experiments; to import one, pass the directory that holds the files.

## Catalogue and helpers

```crystal
FreeBSD::ZFS.describe("compression")   # PropertyInfo: type, values, default, kinds, readonly?, create_only?, inheritable?
FreeBSD::ZFS.catalogue(:volume)        # all properties of a dataset kind
FreeBSD::ZFS::Pool.catalogue
FreeBSD::ZFS.valid_name?("tank/www@x", :snapshot)
FreeBSD::ZFS.parse_size("1.5T")        # => 1649267441664
FreeBSD::ZFS.format_size(1610612736)   # => "1.50G"
```

These need no access to `/dev/zfs`.

## Errors

All errors are `FreeBSD::ZFS::Error`. Each has an `op` (the libzfs call)
and a `code` (libzfs's `EZFS_*`). The subclasses are:

| Class | When |
|---|---|
| `NotFoundError` | no such dataset or pool |
| `ExistsError` | it already exists, or a hold tag exists |
| `PermissionError` | not root and no delegation |
| `BusyError` | mounted, has children or dependents, or the pool is in use |
| `InvalidError` | bad name, property, value or vdev layout |
| `NoSpaceError` | out of space |
| `TypeMismatchError` | the dataset is of the wrong type |
| `SystemError` | anything else, including no kernel module |

## Notes

- libzfs has no stable ABI. The bindings look up every property by name at
  runtime and mirror only long-stable structs and constants, checked
  against the FreeBSD 15.1 headers.
- libzfs is not thread-safe. Every call goes through one process-wide lock.
- When the `vfs.zfs.version.ioctl` sysctl is unreadable, libzfs_core
  terminates the process on its first ioctl. This happens inside jails
  without ZFS. The bindings check the sysctl first and raise `SystemError`
  instead.

[libzfs]: https://openzfs.github.io/openzfs-docs/man/master/8/zfs.8.html

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
