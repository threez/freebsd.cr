class FreeBSD::Kqueue
  # The kqueue filters this wrapper registers (values of <sys/event.h>).
  enum Filter : Int16
    Read     =  -1
    Write    =  -2
    Vnode    =  -4
    Proc     =  -5
    Signal   =  -6
    Timer    =  -7
    User     = -11
    Jail     = -14
    JailDesc = -15
  end

  # What `EVFILT_PROC` reports and is asked for (`NOTE_*` of
  # <sys/event.h>). `Track`, `TrackError` and `Child` are the low bits.
  @[Flags]
  enum ProcEvent : UInt32
    # `watch_process` flag: follow the process across fork(2), reporting
    # `Child` for each new process.
    Track = 0x00000001
    # The kernel could not track a child (out of resources).
    TrackError = 0x00000002
    # Reported for the new process of a tracked fork; `data` is its parent.
    Child = 0x00000004
    # The process exec'd.
    Exec = 0x20000000
    # The process forked.
    Fork = 0x40000000
    # The process exited; `data` is its wait status.
    Exit = 0x80000000_u32
  end

  # What `EVFILT_VNODE` reports and is asked for (`NOTE_*` of
  # <sys/event.h>). `Open`, `Close`, `CloseWrite` and `Read` are new in 15.
  @[Flags]
  enum VnodeEvent : UInt32
    # The file was unlinked.
    Delete = 0x0001
    # Its contents were written.
    Write = 0x0002
    # Its size grew.
    Extend = 0x0004
    # Mode, owner or times changed.
    Attrib = 0x0008
    # The link count changed.
    Link = 0x0010
    # The file was renamed.
    Rename = 0x0020
    # Access was revoked (revoke(2), or the file system went away).
    Revoke = 0x0040
    # The file was opened.
    Open = 0x0080
    # A descriptor opened without write access was closed.
    Close = 0x0100
    # A descriptor opened for writing was closed.
    CloseWrite = 0x0200
    # The file was read.
    Read = 0x0400

    # Everything that does not generate an event for every read or open:
    # the classic `NOTE_DELETE` … `NOTE_REVOKE` set.
    def self.changes : VnodeEvent
      Delete | Write | Extend | Attrib | Link | Rename | Revoke
    end
  end

  # One event delivered by `Kqueue#wait`. The accessors decode `fflags` and
  # `data` for the filter that produced it; asking one that does not match
  # the filter raises or returns nil as documented.
  struct Event
    getter filter : Filter
    # The registration's identifier: pid, signal number, descriptor, timer
    # id, user id or jid, depending on the filter.
    getter ident : UInt64
    # The raw `EV_*` flags (`EV_EOF`, `EV_ERROR`).
    getter flags : UInt16
    getter fflags : UInt32
    getter data : Int64
    # The value given as `tag:` at registration, 0 if none.
    getter tag : UInt64

    def initialize(@filter : Filter, @ident : UInt64, @flags : UInt16, @fflags : UInt32, @data : Int64, @tag : UInt64 = 0_u64)
    end

    # The kernel flagged the event as an error (`data` is the errno), for
    # example a process that could not be tracked.
    def error? : Bool
      @flags & 0x4000_u16 != 0
    end

    # `EV_EOF`: for a process or signal registration, the watched object is
    # gone (the process exited), for a descriptor, the other side is closed.
    def eof? : Bool
      @flags & 0x8000_u16 != 0
    end

    # The `EVFILT_PROC` events in this report.
    def proc_events : ProcEvent
      ProcEvent.new(@fflags & PROC_MASK)
    end

    # The watched (or, for a `Child` event, the new) process id.
    def pid : Int32
      @ident.to_i32
    end

    # True for an `EVFILT_PROC` report of the process exiting.
    def exited? : Bool
      @filter.proc? && proc_events.exit?
    end

    # The process's wait status for an exit report (`#exited?`), nil for
    # anything else.
    def exit_status : Process::Status?
      Process::Status.new(@data.to_i32) if exited?
    end

    # For a `Child` report of a tracked process, the parent's pid.
    def parent_pid : Int32?
      @data.to_i32 if @filter.proc? && proc_events.child?
    end

    # The signal of an `EVFILT_SIGNAL` event, nil for other filters or a
    # number Crystal's `Signal` does not name.
    def signal : ::Signal?
      ::Signal.from_value?(@ident.to_i32) if @filter.signal?
    end

    # The number of times the signal was delivered or the timer expired
    # since the last report (`data`).
    def count : Int64
      @data
    end

    # The `EVFILT_VNODE` events in this report.
    def vnode_events : VnodeEvent
      VnodeEvent.new(@fflags & VNODE_MASK)
    end

    # The `EVFILT_JAIL` / `EVFILT_JAILDESC` report as the notification
    # `FreeBSD::Jail::Watcher#wait` returns, nil for other filters.
    def jail : FreeBSD::Jail::Notification?
      return unless @filter.jail? || @filter.jail_desc?
      multi = @fflags & JAIL_MULTI != 0
      FreeBSD::Jail::Notification.new(
        FreeBSD::Jail::Event.new(@fflags & JAIL_CTRLMASK), @data, multi)
    end

    PROC_MASK     = 0xe0000007_u32
    VNODE_MASK    =     0x07ff_u32
    JAIL_MULTI    = 0x08000000_u32
    JAIL_CTRLMASK = 0xf0000000_u32
  end
end
