class FreeBSD::Kqueue
  getter? closed : Bool = false

  @io : IO::FileDescriptor?
  @owned = Set(Int32).new
  @pending = Deque(Event).new
  @mutex = Mutex.new

  # Creates a kqueue (close-on-exec). A kqueue is not inherited across
  # fork(2): create it in the process that uses it.
  def initialize
    {% if flag?(:freebsd) %}
      kq = LibC.kqueue1(LibC::O_CLOEXEC)
      raise Error.from_errno("kqueue1", "", Errno.value) if kq < 0
      # The kqueue descriptor is itself pollable: it is readable while
      # events are pending. Waiting for that through the fiber scheduler is
      # what keeps other fibers running. (A kqueue descriptor rejects
      # O_NONBLOCK: it is only ever polled with a zero timeout.)
      @io = IO::FileDescriptor.new(handle: kq)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The kqueue descriptor, for registering it with another kqueue or
  # poller. Do not read from it.
  def fd : Int32
    io.fd
  end

  private def io : IO::FileDescriptor
    @io.try { |file| return file unless @closed }
    raise ClosedError.new("kevent", "kevent: kqueue is closed", Errno::EBADF)
  end

  # A monotonic clock reading (`Time.instant` on Crystal 1.22 and later).
  # :nodoc:
  def self.now
    {% if compare_versions(Crystal::VERSION, "1.22.0") >= 0 %}
      Time.instant
    {% else %}
      Time.monotonic
    {% end %}
  end

  # Watches process *pid* (`EVFILT_PROC`). `events` selects `Exit`, `Fork`
  # and `Exec`; `track: true` also follows the process across fork(2): each
  # new process is reported with `Child` (its parent in `Event#parent_pid`),
  # and the child is watched for the same events.
  #
  # An exit is reported once, with the wait status, and ends the watch. It
  # works for children and for unrelated processes (permission to see the
  # process is needed) and does not reap: the exit is seen whoever waits for
  # the process. Raises `NotFoundError` for a pid that does not exist.
  def watch_process(pid : Int, events : ProcEvent = ProcEvent::Exit, *, track : Bool = false, tag : Int = 0) : Nil
    mask = events & (ProcEvent::Exit | ProcEvent::Fork | ProcEvent::Exec)
    mask |= ProcEvent::Track if track
    register("process #{pid}", pid.to_u64, Filter::Proc, flags: LibC::EV_ADD | LibC::EV_CLEAR,
      fflags: mask.value, tag: tag.to_u64)
  end

  # Watches signal *signal* (`EVFILT_SIGNAL`): `Event#count` is how many
  # times it was delivered since the last report. The default action still
  # happens (a SIGTERM still kills the process): this only observes. With
  # `ignore: true` the signal's disposition is set to ignore, so a
  # supervisor can consume SIGTERM, SIGHUP and the like through the queue
  # (SIGCHLD excepted: an ignored SIGCHLD is not recorded; leave it alone).
  def watch_signal(signal : ::Signal, *, ignore : Bool = false, tag : Int = 0) : Nil
    signal.ignore if ignore
    register("signal #{signal}", signal.value.to_u64, Filter::Signal, flags: LibC::EV_ADD | LibC::EV_CLEAR,
      tag: tag.to_u64)
  end

  # Watches the open file *file* (`EVFILT_VNODE`); `file` stays the
  # caller's. Reports `Event#vnode_events`. A file that is renamed or
  # unlinked and recreated needs a new watch. `NotFoundError` when
  # *file* is closed.
  def watch_vnode(file : IO::FileDescriptor, events : VnodeEvent = VnodeEvent.changes, *, tag : Int = 0) : Nil
    watch_vnode(file.fd, events, tag: tag)
  end

  # :ditto:
  def watch_vnode(fd : Int32, events : VnodeEvent = VnodeEvent.changes, *, tag : Int = 0) : Nil
    register("descriptor #{fd}", fd.to_u64, Filter::Vnode, flags: LibC::EV_ADD | LibC::EV_CLEAR,
      fflags: events.value, tag: tag.to_u64)
  end

  # Opens *path* read-only and watches it; the kqueue owns the descriptor
  # (closed by `#unwatch`, `#close`) and the registration's ident is
  # returned, which `Event#ident` repeats. Opening a directory watches
  # changes to its entries (`Write`, `Link`, …). A symlink in the last
  # component is not followed by default (`follow: false`: opening it fails
  # with `ELOOP`/`EMLINK`, raised as `Error`); pass `follow: true` for a path
  # you trust to be a link.
  #
  # The file is opened without blocking (a planted FIFO cannot hang the
  # process) and must be a regular file or a directory: anything else (FIFO,
  # device, socket) raises `InvalidError` unless *special* is true. A path with
  # a NUL byte raises `InvalidError`. `follow: true` resolves a symlink to
  # whatever it points at: never use it for a path in a directory other
  # users can write to.
  def watch_vnode(path : String | Path, events : VnodeEvent = VnodeEvent.changes, *, follow : Bool = false,
                  special : Bool = false, tag : Int = 0) : Int32
    {% if flag?(:freebsd) %}
      path = path.to_s
      raise InvalidError.new("open", "open #{path.inspect}: path contains a NUL byte", Errno::EINVAL) if path.includes?('\0')
      flags = LibC::O_RDONLY | LibC::O_CLOEXEC | LibC::O_NONBLOCK
      flags |= LibC::O_NOFOLLOW unless follow
      fd = LibC.open(path, flags)
      raise Error.from_errno("open", path, Errno.value) if fd < 0
      begin
        unless special
          stat = uninitialized LibC::Stat
          raise Error.from_errno("fstat", path, Errno.value) if LibC.fstat(fd, pointerof(stat)) != 0
          type = stat.st_mode & LibC::S_IFMT
          unless type == LibC::S_IFREG || type == LibC::S_IFDIR
            raise InvalidError.new("open", "open #{path.inspect}: not a regular file or directory (pass special: true to watch it)", Errno::EINVAL)
          end
        end
        watch_vnode(fd, events, tag: tag)
      rescue ex
        LibC.close(fd)
        raise ex
      end
      @owned << fd
      fd
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Starts timer *id* (`EVFILT_TIMER`) firing every *interval* (`one_shot:
  # true`: once). `Event#count` is the number of expirations since the last
  # report. Registering an *id* again replaces the timer.
  def timer(id : Int, interval : Time::Span, *, one_shot : Bool = false, tag : Int = 0) : Nil
    ns = interval.total_nanoseconds.to_i64
    raise InvalidError.new("kevent", "kevent: timer interval must be positive", Errno::EINVAL) if ns <= 0
    flags = LibC::EV_ADD
    flags |= LibC::EV_ONESHOT if one_shot
    register("timer #{id}", id.to_u64, Filter::Timer, flags: flags,
      fflags: LibKqueue::NOTE_NSECONDS, data: ns, tag: tag.to_u64)
  end

  # Watches the jail *jid* (`EVFILT_JAIL`, FreeBSD 15) for the given
  # events. Same semantics as `FreeBSD::Jail.watch`; `Event#jail` decodes
  # the report. `Remove` is always watched and ends the registration.
  # Raises `NotFoundError` for an unknown jid.
  def watch_jail(jid : Int, events : FreeBSD::Jail::Event = FreeBSD::Jail::Event::All, *, tag : Int = 0) : Nil
    register("jail #{jid}", jid.to_u64, Filter::Jail, flags: LibC::EV_ADD | LibC::EV_CLEAR,
      fflags: (events | FreeBSD::Jail::Event::Remove).value, tag: tag.to_u64)
  end

  # Watches the jail of a handle (`EVFILT_JAILDESC` on its jail descriptor
  # when it has one, `EVFILT_JAIL` on its jid otherwise). The descriptor
  # watch ends when the handle's descriptor is closed (`Handle#remove` and
  # `#close` do that): watch by jid to see a removal made through the handle.
  def watch_jail(handle : FreeBSD::Jail::Handle, events : FreeBSD::Jail::Event = FreeBSD::Jail::Event::All, *, tag : Int = 0) : Nil
    if desc = handle.descriptor
      watch_jail_descriptor(desc.fd, events, tag: tag)
    else
      watch_jail(handle.jid, events, tag: tag)
    end
  end

  # Watches the jail behind the jail descriptor *fd* (`EVFILT_JAILDESC`);
  # the event's ident is *fd*.
  def watch_jail_descriptor(fd : Int32, events : FreeBSD::Jail::Event = FreeBSD::Jail::Event::All, *, tag : Int = 0) : Nil
    register("jail descriptor #{fd}", fd.to_u64, Filter::JailDesc, flags: LibC::EV_ADD | LibC::EV_CLEAR,
      fflags: (events | FreeBSD::Jail::Event::Remove).value, tag: tag.to_u64)
  end

  # Registers user event *id* (`EVFILT_USER`): `#trigger` makes it appear
  # from any fiber or thread, to wake a `#wait`. Edge-triggered, so
  # several triggers before a wait report once.
  def user(id : Int = 0, *, tag : Int = 0) : Nil
    register("user event #{id}", id.to_u64, Filter::User, flags: LibC::EV_ADD | LibC::EV_CLEAR,
      fflags: LibKqueue::NOTE_FFNOP, tag: tag.to_u64)
  end

  # Fires user event *id* (registered with `#user`).
  def trigger(id : Int = 0) : Nil
    # EV_KEEPUDATA: do not reset the tag given at registration.
    register("user event #{id}", id.to_u64, Filter::User, flags: LibKqueue::EV_KEEPUDATA,
      fflags: LibC::NOTE_TRIGGER)
  end

  # Removes the registration of *filter* on *ident* (the pid, signal
  # number, descriptor, timer id or jid), closing a descriptor opened by
  # `#watch_vnode(path)`. `NotFoundError` when there is none (one-shot
  # registrations and exited processes are removed by the kernel).
  def unwatch(filter : Filter, ident : Int) : Nil
    register("#{filter} #{ident}", ident.to_u64, filter, flags: LibC::EV_DELETE)
  rescue ex : ClosedError
    # EBADF for a descriptor that is not open: there is no such watch.
    raise ex if @closed
    raise NotFoundError.new(ex.op, ex.message.to_s, ex.errno)
  ensure
    LibC.close(ident.to_i32) if filter.vnode? && @owned.delete(ident.to_i32)
  end

  # Upper bound for the *max* argument of `#wait`.
  MAX_EVENTS = 4096

  # Waits for events, up to *max* at once, and returns them; an empty array
  # when *timeout* elapses first (nil waits forever). Other fibers run
  # meanwhile, and it is cancelled by `#close` (returning an empty array).
  #
  # One fiber at a time may wait on a kqueue: others queue behind it.
  #
  # *max* is clamped to `MAX_EVENTS` (4096; the buffer is allocated per call,
  # 64 bytes per event).
  def wait(timeout : Time::Span? = nil, max : Int = 64) : Array(Event)
    @mutex.synchronize { collect(timeout, max.to_i32.clamp(1, MAX_EVENTS)) }
  end

  # The next event, or nil when *timeout* elapses first (or the kqueue is
  # closed).
  def next_event(timeout : Time::Span? = nil) : Event?
    @mutex.synchronize do
      if @pending.empty?
        @pending.concat(collect(timeout, 64))
      end
      @pending.shift?
    end
  end

  # Yields every event until the kqueue is closed (or the block breaks).
  def each(& : Event ->) : Nil
    until @closed
      event = next_event || next
      yield event
    end
  end

  # Closes the kqueue and the descriptors it opened. Idempotent. A fiber
  # waiting in `#wait` returns an empty array.
  def close : Nil
    return if @closed
    @closed = true
    @owned.each { |owned| LibC.close(owned) }
    @owned.clear
    @io.try(&.close)
  end

  private def register(subject : String, ident : UInt64, filter : Filter, *, flags : UInt16,
                       fflags : UInt32 = 0_u32, data : Int64 = 0_i64, tag : UInt64 = 0_u64) : Nil
    {% if flag?(:freebsd) %}
      fd = io.fd
      change = LibC::Kevent.new
      change.ident = ident
      change.filter = filter.value
      change.flags = flags
      change.fflags = fflags
      change.data = data
      change.udata = Pointer(Void).new(tag)
      loop do
        break if LibC.kevent(fd, pointerof(change), 1, nil, 0, nil) >= 0
        errno = Errno.value
        next if errno.eintr?
        raise Error.from_errno("kevent", subject, errno)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Polls, and while nothing is pending waits for the kqueue descriptor to
  # become readable (`FiberPoll`, so other fibers run), until *timeout*.
  private def collect(timeout : Time::Span?, max : Int32) : Array(Event)
    {% if flag?(:freebsd) %}
      deadline = timeout.try { |span| Kqueue.now + span }
      buffer = Pointer(LibC::Kevent).malloc(max)
      loop do
        return [] of Event if @closed
        n = poll(buffer, max)
        return buffer.to_slice(n).map { |ev| to_event(ev) }.to_a if n > 0

        remaining = nil
        if deadline
          remaining = deadline - Kqueue.now
          return [] of Event if remaining <= Time::Span.zero
        end
        case FiberPoll.wait(io.fd, remaining) { @closed }
        when .closed?
          return [] of Event
        when .timeout?
          return [] of Event if (n = poll(buffer, max)) == 0
          return buffer.to_slice(n).map { |ev| to_event(ev) }.to_a
        end
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  {% if flag?(:freebsd) %}
    # kevent(2) without waiting.
    private def poll(buffer : Pointer(LibC::Kevent), max : Int32) : Int32
      zero = LibC::Timespec.new
      loop do
        return 0 if @closed
        n = LibC.kevent(io.fd, nil, 0, buffer, max, pointerof(zero))
        return n.to_i32 if n >= 0
        errno = Errno.value
        next if errno.eintr?
        return 0 if @closed
        raise Error.from_errno("kevent", "wait", errno)
      end
    end

    private def to_event(ev : LibC::Kevent) : Event
      Event.new(Filter.new(ev.filter), ev.ident.to_u64, ev.flags, ev.fflags, ev.data, ev.udata.address)
    end
  {% end %}
end
