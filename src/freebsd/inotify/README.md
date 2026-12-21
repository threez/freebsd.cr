# FreeBSD::Inotify

inotify(2), new in FreeBSD 15: watch files and directories for changes
without polling and without opening every entry, with typed events and
fiber-friendly reads.

```crystal
require "freebsd/inotify"
```

> **Platform:** FreeBSD 15 or later (`inotify_init1` and friends are new
> in 15's libc, so a program using this module needs 15 to run). On other platforms
> the shard compiles and `FreeBSD::Inotify.new` raises
> `FreeBSD::Inotify::UnsupportedPlatformError`. No privileges needed beyond
> read access to what is watched.

```crystal
inotify = FreeBSD::Inotify.new
M = FreeBSD::Inotify::Mask
inotify.watch("/usr/local/etc/app", M::Create | M::Delete | M::Modify | M::Move)

inotify.each do |event|
  case
  when event.mask.create?   then puts "new #{event.path}"
  when event.mask.moved_to?  then puts "moved in #{event.name} (cookie #{event.cookie})"
  when event.overflow?       then puts "events lost, rescan"
  else puts "#{event.mask} #{event.path}"
  end
end
```

## Watching

`watch(path, events)` returns the watch descriptor (`Event#wd`). Watching a
directory reports its entries (`Event#name`) as well as the directory
itself (name is nil). `events` is a `Mask`, which also carries the watch
flags:

| Mask | Meaning |
| --- | --- |
| `Access`, `Modify`, `Attrib`, `Open` | file reads, writes, metadata, opens |
| `CloseWrite`, `CloseNowrite`, `Close` | close of a descriptor opened for writing / read-only |
| `Create`, `Delete` | entry added / removed in a watched directory |
| `MovedFrom`, `MovedTo`, `Move` | rename out of / into a watched directory; the two share `Event#cookie` (on UFS, FreeBSD 15.2 reports cookie 0 for both, so renames cannot be paired there; ZFS sets it) |
| `DeleteSelf`, `MoveSelf` | the watched object went away / was renamed |
| `AllEvents` | all of the above (the default) |
| `OnlyDir`, `DontFollow`, `MaskAdd`, `MaskCreate`, `OneShot` | watch flags |

Reported by the kernel: `IsDir` (the subject is a directory), `Ignored`
(the watch is gone: deleted object, `OneShot`, `unwatch`, unmount),
`Unmount` and `QOverflow` (events were dropped; `wd` is -1, rescan).

Watching an object again replaces its mask and returns the same
descriptor; `MaskAdd` adds to it, `MaskCreate` raises
`AlreadyWatchedError` instead. `unwatch(wd)` removes a watch (an
`Ignored` event follows; do not call it again after `Ignored`).
`watch_path(wd)` and `Event#path` give the path a watch was created with.

## Reading, and the fiber scheduler

```crystal
inotify.wait(5.seconds)      # Array(Event); empty on timeout or close
inotify.next_event           # Event? (nil on timeout or close)
inotify.each { |event| }     # until closed
```

The descriptor is non-blocking and read through Crystal's event loop, so
waiting parks only the fiber. One fiber reads at a time. `wait` returns
every record one read delivered. Events queue in the kernel up
to `vfs.inotify.max_events`, then collapse into one `QOverflow`.

## Capability mode

`watch(dir, path, events)` is `inotify_add_watch_at(2)`: the path is
relative to a directory descriptor, so nothing global is looked up and it
works after `cap_enter`:

```crystal
dir = FreeBSD::Capsicum::Directory.open("/srv/data", rights: [:lookup, :fstat])
inotify = FreeBSD::Inotify.new
FreeBSD::Capsicum::Capability::Rights.new(:read, :event, :inotify_add, :inotify_rm)
  .apply_to(inotify.fd)
FreeBSD::Capsicum.sandbox!

inotify.watch(dir.fd, ".", M::Create | M::Delete)   # the directory itself
inotify.watch(dir.fd, "sub/dir", M::Modify)       # beneath it
inotify.watch("/srv/data")                      # raises CapabilityError
```

- `Lookup` is needed on the directory descriptor.
- `Capability::Right::InotifyAdd` and `InotifyRm` belong on the *inotify*
  descriptor (limit it before `cap_enter`); without them `watch` /
  `unwatch` raise `CapabilityError` (`ENOTCAPABLE`). `Read` and `Event`
  let the descriptor be read and waited on.
- A path-based `watch` raises `CapabilityError` (`ECAPMODE`).
- `Inotify.new` itself is allowed in capability mode.

## Errors

`FreeBSD::Inotify::Error` with `NotFoundError`, `NotDirectoryError`
(`OnlyDir`), `AlreadyWatchedError` (`MaskCreate`), `PermissionError`,
`LimitError` (descriptors, `vfs.inotify.max_user_instances`,
`max_user_watches`), `ClosedError`, `InvalidError` (unknown watch
descriptor), `CapabilityError` and `SystemError`; `#errno` has the errno.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
