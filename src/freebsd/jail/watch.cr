module FreeBSD::Jail
  # What a `Watcher` reports (`NOTE_JAIL_*` of <sys/event.h>).
  @[Flags]
  enum Event : UInt32
    # The jail was removed. Always reported: it ends the watch.
    Remove = 0x10000000
    # A process attached to the jail (`jail_attach(2)`, `jexec`).
    Attach = 0x20000000
    # The jail's parameters changed (`jail_set(2)`).
    Set = 0x40000000
    # A child jail was created.
    Child = 0x80000000
  end

  # One kqueue report of a `Watcher`: the events since the last one and, if
  # exactly one process attached or child jail was created, its pid or jid.
  record Notification, events : Event, data : Int64, multi : Bool do
    # The child jail's jid, if one child was created (nil when several were).
    def child_jid : Int32?
      data.to_i32 if events.child? && !multi && data != 0
    end

    # The attached process id, if one process attached (nil when several did).
    def attached_pid : Int32?
      data.to_i32 if events.attach? && !multi && data != 0
    end

    # True when the jail is gone and the watch is over.
    def removed? : Bool
      events.remove?
    end
  end

  # Watches a jail for changes, attaches, child jails and removal with
  # kqueue (`EVFILT_JAILDESC` on a jail descriptor, or `EVFILT_JAIL` on a
  # jid). Events between two `#wait` calls are merged into one
  # `Notification`. Obtained from `Handle#watch` or `Jail.watch`.
  #
  # ```
  # watcher = jail.watch(:attach)
  # jail.run("true")
  # watcher.wait(5.seconds) # => Notification(events: Attach, data: 4711, ...)
  # watcher.close
  # ```
  class Watcher
    getter? closed : Bool = false
    @kq : Int32 = -1

    # :nodoc:
    def initialize(ident : Int, filter : Int16, events : Event)
      {% if flag?(:freebsd) %}
        @kq = LibC.kqueue1(LibC::O_CLOEXEC)
        raise Error.from_errno("kqueue1", Errno.value) if @kq < 0
        change = LibC::Kevent.new
        change.ident = ident.to_u64
        change.filter = filter
        change.flags = LibC::EV_ADD | LibC::EV_CLEAR
        change.fflags = (events | Event::Remove).value
        if LibC.kevent(@kq, pointerof(change), 1, nil, 0, nil) < 0
          errno = Errno.value
          LibC.close(@kq)
          @closed = true
          raise NotFoundError.new("kevent", "kevent: jail #{ident} not found", errno) if errno.enoent?
          raise Error.from_errno("kevent", errno)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Waits for the next events; nil when `timeout` elapses first. After a
    # notification with `removed?` the watch is over and further waits
    # return nil at their timeout (or block without one).
    def wait(timeout : Time::Span? = nil) : Notification?
      raise Error.new("kevent", "jail watcher is closed", Errno::EBADF) if @closed
      {% if flag?(:freebsd) %}
        event = LibC::Kevent.new
        ts = LibC::Timespec.new
        ts_ptr = Pointer(LibC::Timespec).null
        if timeout
          ns = timeout.total_nanoseconds.to_i64.clamp(0_i64, nil)
          ts.tv_sec = LibC::TimeT.new(ns // 1_000_000_000)
          ts.tv_nsec = ns.remainder(1_000_000_000)
          ts_ptr = pointerof(ts)
        end
        n = Jail.syscall { LibC.kevent(@kq, nil, 0, pointerof(event), 1, ts_ptr) }
        raise Error.from_errno("kevent", Errno.value) if n < 0
        return if n == 0
        multi = event.fflags & NOTE_JAIL_MULTI != 0
        events = Event.new(event.fflags & NOTE_JAIL_CTRLMASK)
        Notification.new(events, event.data, multi)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Yields every notification until the jail is removed (that last one
    # included) or the watcher is closed.
    def each(& : Notification ->) : Nil
      until @closed
        notification = wait || next
        yield notification
        break if notification.removed?
      end
    end

    # Closes the kqueue. Idempotent.
    def close : Nil
      return if @closed
      @closed = true
      LibC.close(@kq)
    end

    def finalize
      close
    end

    private NOTE_JAIL_MULTI    = 0x08000000_u32
    private NOTE_JAIL_CTRLMASK = 0xf0000000_u32
    # :nodoc:
    EVFILT_JAIL = -14_i16
    # :nodoc:
    EVFILT_JAILDESC = -15_i16
  end

  # Watches the jail `jid` (0: the jail this process runs in) by id. Raises
  # `NotFoundError` when there is no such jail. See `Watcher`.
  def self.watch(jid : Int = 0, events : Event = Event::All) : Watcher
    Watcher.new(jid, Watcher::EVFILT_JAIL, events)
  end

  # Yields every notification about jail `jid` until it is removed.
  def self.watch(jid : Int, events : Event = Event::All, & : Notification ->) : Nil
    watcher = watch(jid, events)
    begin
      watcher.each { |notification| yield notification }
    ensure
      watcher.close
    end
  end

  # Runs a blocking syscall so other fibers keep running (`Fiber.syscall`
  # on Crystal 1.20 and later).
  # :nodoc:
  def self.syscall(&)
    {% if compare_versions(Crystal::VERSION, "1.20.0") >= 0 %}
      ::Fiber.syscall { yield }
    {% else %}
      yield
    {% end %}
  end

  class Handle
    # Watches this jail for changes, attaches, child jails and removal
    # (through the jail descriptor when the handle has one). See `Watcher`.
    #
    # A descriptor watch ends when the descriptor is closed: the kernel
    # drops its registration, and with it events not read yet. `#remove`
    # and `#close` close the descriptor, so to see the removal of a jail
    # removed through this handle, watch it by jid (`Jail.watch(jid)`).
    def watch(events : Event = Event::All) : Watcher
      if desc = @descriptor
        desc.check_open!
        Watcher.new(desc.fd, Watcher::EVFILT_JAILDESC, events)
      else
        Jail.watch(@jid, events)
      end
    end

    # Yields every notification about this jail until it is removed.
    def watch(events : Event = Event::All, & : Notification ->) : Nil
      watcher = watch(events)
      begin
        watcher.each { |notification| yield notification }
      ensure
        watcher.close
      end
    end
  end
end
