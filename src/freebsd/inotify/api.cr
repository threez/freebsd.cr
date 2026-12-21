class FreeBSD::Inotify
  # Room for several records, each at most 16 + NAME_MAX + 1 bytes
  # (padded). The kernel returns EINVAL for a buffer smaller than the next
  # record.
  BUFFER_SIZE = 16 * 1024

  getter? closed : Bool = false

  @io : IO::FileDescriptor?
  @watches = {} of Int32 => String
  @pending = Deque(Event).new
  @buffer = Bytes.new(BUFFER_SIZE)
  @mutex = Mutex.new

  # Creates an inotify descriptor (`inotify_init1(IN_NONBLOCK |
  # IN_CLOEXEC)`). Unlike a kqueue it is inherited by fork(2) and can be
  # passed over a unix socket.
  def initialize
    {% if flag?(:freebsd) %}
      fd = LibInotify.inotify_init1(LibInotify::IN_NONBLOCK | LibInotify::IN_CLOEXEC)
      raise Error.from_errno("inotify_init1", "", Errno.value) if fd < 0
      @io = IO::FileDescriptor.new(handle: fd)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The inotify descriptor itself, for `Capsicum` rights or another
  # poller. Reading from it behind this object's back loses events.
  def fd : Int32
    io.fd
  end

  private def io : IO::FileDescriptor
    @io.try { |file| return file unless @closed }
    raise ClosedError.new("inotify", "inotify: descriptor is closed", Errno::EBADF)
  end

  private def check_path!(path : String) : Nil
    return unless path.includes?('\0')
    raise InvalidError.new("inotify_add_watch", "inotify_add_watch: path contains a NUL byte", Errno::EINVAL)
  end

  # Watches *path* for *events* (`inotify_add_watch(2)`) and returns the
  # watch descriptor, which `Event#wd` repeats. Watching a directory
  # reports its entries too (with `Event#name`). *events* may carry watch
  # flags (`Mask::OnlyDir`, `DontFollow`, `MaskAdd`, `MaskCreate`,
  # `OneShot`). Watching an object that is watched already replaces its
  # mask (and returns the same descriptor) unless `MaskAdd` or
  # `MaskCreate` is given.
  #
  # A path with a NUL byte raises `InvalidError` (the kernel would use only
  # the text before it). A symlink is followed unless `Mask::DontFollow` is
  # given; pass it for a path in a directory other users can write to.
  #
  # `Event#path` is the string given here (joined with the entry name), not
  # the object that is watched: after the directory is renamed or a component
  # is replaced by a symlink it names something else. A privileged watcher
  # that acts on an event should watch a directory descriptor
  # (`watch(dir, ".")`) and use `openat(2)` relative to it.
  def watch(path : String | Path, events : Mask = Mask::AllEvents) : Int32
    {% if flag?(:freebsd) %}
      path = path.to_s
      check_path!(path)
      fd = io.fd
      wd = LibInotify.inotify_add_watch(fd, path, events.value)
      raise Error.from_errno("inotify_add_watch", path, Errno.value) if wd < 0
      @watches[wd] = path
      wd
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Watches *path* relative to the directory descriptor *dir*
  # (`inotify_add_watch_at(2)`), so no global path is looked up: it works
  # in capability mode, where *dir* needs the `Lookup` and `InotifyAdd`
  # rights (`FreeBSD::Capsicum::Directory`, or `cap_rights_limit`). Use "."
  # to watch the directory itself.
  def watch(dir : IO::FileDescriptor, path : String | Path, events : Mask = Mask::AllEvents) : Int32
    watch(dir.fd, path, events)
  end

  # :ditto:
  def watch(dir : Int32, path : String | Path, events : Mask = Mask::AllEvents) : Int32
    {% if flag?(:freebsd) %}
      path = path.to_s
      check_path!(path)
      fd = io.fd
      wd = LibInotify.inotify_add_watch_at(fd, dir, path, events.value)
      raise Error.from_errno("inotify_add_watch_at", path, Errno.value) if wd < 0
      @watches[wd] = path
      wd
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Removes the watch *wd* (`inotify_rm_watch(2)`; needs the `InotifyRm`
  # right in capability mode). An `Ignored` event follows. `InvalidError`
  # for a watch that is not registered (or was removed already by the
  # kernel: after `Ignored` do not call this).
  def unwatch(wd : Int) : Nil
    {% if flag?(:freebsd) %}
      fd = io.fd
      if LibInotify.inotify_rm_watch(fd, wd.to_i32) < 0
        raise Error.from_errno("inotify_rm_watch", "watch #{wd}", Errno.value)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The path a watch was created with, nil when unknown.
  def watch_path(wd : Int) : String?
    @watches[wd.to_i32]?
  end

  # Waits for events and returns every record the kernel has queued (at
  # least one), or an empty array when *timeout* elapses first (nil waits
  # forever) or the inotify descriptor is closed meanwhile. Other fibers
  # run while it waits.
  #
  # One fiber at a time may read: others queue behind it.
  def wait(timeout : Time::Span? = nil) : Array(Event)
    @mutex.synchronize do
      events = [] of Event
      events.concat(@pending)
      @pending.clear
      events.concat(read_events(timeout)) if events.empty?
      events
    end
  end

  # The next event, or nil at *timeout* (or when closed).
  def next_event(timeout : Time::Span? = nil) : Event?
    @mutex.synchronize do
      @pending.concat(read_events(timeout)) if @pending.empty?
      @pending.shift?
    end
  end

  # Yields every event until the descriptor is closed (or the block
  # breaks).
  def each(& : Event ->) : Nil
    until @closed
      event = next_event || next
      yield event
    end
  end

  # Closes the descriptor, which removes every watch. Idempotent. A fiber
  # waiting for events returns an empty array.
  def close : Nil
    return if @closed
    @closed = true
    @io.try(&.close)
  end

  private def read_events(timeout : Time::Span?) : Array(Event)
    {% if flag?(:freebsd) %}
      loop do
        return [] of Event if @closed
        fd = io.fd
        count = LibC.read(fd, @buffer.to_unsafe, @buffer.size)
        if count > 0
          events = Event.parse(@buffer[0, count], @watches)
          events.each { |event| @watches.delete(event.wd) if event.ignored? }
          return events
        end
        return [] of Event if count == 0
        errno = Errno.value
        next if errno.eintr?
        return [] of Event if @closed
        raise Error.from_errno("read", "inotify", errno) unless errno.eagain?
        case FiberPoll.wait(fd, timeout) { @closed }
        when .closed?, .timeout?
          return [] of Event
        end
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
