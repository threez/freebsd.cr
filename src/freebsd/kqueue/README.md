# FreeBSD::Kqueue

One kqueue(2) event source for a supervisor: process exit / fork / exec,
signals, file changes, timers, jails and user wakeups in a single queue,
read cooperatively so other fibers keep running.

```crystal
require "freebsd/kqueue"
```

> **Platform:** FreeBSD. On other platforms the shard compiles, and
> `FreeBSD::Kqueue.new` raises `FreeBSD::Kqueue::UnsupportedPlatformError`.
> `EVFILT_JAIL` / `EVFILT_JAILDESC` need FreeBSD 15. No privileges are
> needed except to watch other users' processes or jails you cannot see.
> `kqueue` and `kevent` are allowed in capability mode.

```crystal
kq = FreeBSD::Kqueue.new
child = Process.new("/usr/sbin/daemon", ["-f", "sleep", "60"])

kq.watch_process(child.pid, tag: 1)       # exit, with its wait status
kq.watch_signal(Signal::TERM, ignore: true)
kq.timer(1, 5.seconds)                    # heartbeat

kq.each do |event|
  case event.filter
  when .proc?   then puts "#{event.pid} exited: #{event.exit_status}" if event.exited?
  when .signal? then break puts "got #{event.signal}"
  when .timer?  then puts "tick"
  end
end
kq.close
```

## Registering

| Method | Filter | Event |
| --- | --- | --- |
| `watch_process(pid, events, track:)` | `EVFILT_PROC` | `Exit`, `Fork`, `Exec`, plus `Child` for tracked forks |
| `watch_signal(signal, ignore:)` | `EVFILT_SIGNAL` | `count` deliveries since the last report |
| `watch_vnode(file / fd / path, events)` | `EVFILT_VNODE` | `vnode_events`: write, delete, rename, attrib, link, revoke and 15's open / close / close-write / read |
| `timer(id, interval, one_shot:)` | `EVFILT_TIMER` | `count` expirations (nanosecond resolution) |
| `watch_jail(jid or handle, events)` (after `require "freebsd/jail/kqueue"`) | `EVFILT_JAIL` / `EVFILT_JAILDESC` | `event.jail`, the same `FreeBSD::Jail::Notification` as `Jail::Watcher` |
| `user(id)` / `trigger(id)` | `EVFILT_USER` | wake a waiter from any fiber or thread |

Every call takes a `tag:` (an integer returned in `Event#tag`), so a
supervisor can map an event to its service without a table lookup.
`unwatch(filter, ident)` removes a registration; the kernel drops
registrations that end by themselves (an exited process, a one-shot timer,
a removed jail). A missing process, file or jail raises `NotFoundError`.

`watch_vnode(path)` opens the path read-only (with `O_NOFOLLOW`: a symlink
in the last component fails; `follow: true` follows it for a path you trust)
and returns the descriptor,
which the kqueue owns and closes on `unwatch` or `close`; the `File` /
descriptor forms leave it to the caller. Watching a directory reports its
entries being added and removed (`Write`).

## Waiting, and the fiber scheduler

```crystal
events = kq.wait(5.seconds)        # Array(Event); empty on timeout
event  = kq.next_event             # one Event, nil on timeout or close
kq.each { |event| ... }            # until closed
```

A kqueue descriptor is itself readable while events are pending. `wait`
polls with a zero timeout and, when there is nothing, parks the fiber on
the descriptor through Crystal's own event loop (`wait_readable`, with the
remaining timeout), then polls again. So nothing blocks a thread: other
fibers, timers and sockets run while a supervisor waits, and with the
multi-threaded runtime no thread is tied up in `kevent(2)`. `close` from
another fiber wakes the waiter, which returns empty.

- One fiber waits on a kqueue at a time (others queue behind it).
- A kqueue is not inherited by `fork(2)`: create it in the process that
  uses it. Crystal's own event loop has its own kqueue; the two are
  independent.

## Process watches

- `Exit` is reported once, with `event.exit_status` (a `Process::Status`).
  It does not reap: Crystal's `Process#wait` still collects the child.
- `track: true` follows forks: each new process is reported with
  `ProcEvent::Child` (`event.pid` is the child, `event.parent_pid` the
  parent) and watched for the same events. When the kernel cannot track a
  child it reports `TrackError`.
- Registration races a fast exit: when the process is already gone the
  kernel answers `ESRCH` (`NotFoundError`). Watch before the child can
  exit, or use a process descriptor (`FreeBSD::Capsicum::ProcessDescriptor`)
  which has no such race.

## Signals

`EVFILT_SIGNAL` observes: the signal's default action still happens (a
`SIGTERM` still kills the process). `ignore: true` sets the disposition
to ignore so the signal is delivered to the queue only. The filter
sees ignored signals, except `SIGCHLD`, which is not recorded when ignored
(leave it alone, Crystal's runtime uses it).

## Jails

`watch_jail` reuses the notification types of `FreeBSD::Jail::Watcher`
(`Jail::Event`, `Jail::Notification`); a supervisor can watch several
jails, processes and timers in the same queue where `Jail::Watcher` has a
queue per jail. A watch on a jail descriptor ends when the descriptor is
closed (`Handle#remove` closes it): to see the removal of a jail removed
through its own handle watch it by jid.

## Errors

`FreeBSD::Kqueue::Error` with `NotFoundError` (ESRCH, ENOENT),
`PermissionError`, `InvalidError`, `ClosedError` (closed kqueue or bad
descriptor) and `SystemError`; `#errno` has the errno.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
