module FreeBSD::ZFS
  # One entry of the kernel's ZFS event log (`zpool events -v`): pool and
  # dataset changes (`sysevent.fs.zfs.*`), errors (`ereport.fs.zfs.*`),
  # scrubs, resilvers, vdev state changes and so on.
  struct Event
    # The event class, e.g. `"sysevent.fs.zfs.pool_create"`,
    # `"ereport.fs.zfs.checksum"`.
    getter event_class : String
    # The event id, increasing over the life of the kernel module.
    getter eid : UInt64
    # When the event was posted.
    getter time : Time
    # Every attribute of the event (`pool`, `pool_guid`, `vdev_path`, …),
    # including `class`, `eid` and `time`.
    getter attributes : Hash(String, NvValue)

    def initialize(@event_class : String, @eid : UInt64, @time : Time, @attributes : Hash(String, NvValue))
    end

    # :nodoc:
    def self.from(attributes : Hash(String, NvValue)) : Event
      time = attributes["time"]?.as?(Array(NvValue))
      seconds = time.try(&.[0]?).as?(Int64) || 0_i64
      nanos = time.try(&.[1]?).as?(Int64) || 0_i64
      new(attributes["class"]?.as?(String) || "", attributes["eid"]?.as?(UInt64) || 0_u64,
        Time.unix(seconds) + nanos.nanoseconds, attributes)
    end

    # The attribute *name*, or nil.
    def []?(name : String) : NvValue
      attributes[name]?
    end

    # The pool the event is about, if any.
    def pool : String?
      attributes["pool"]?.as?(String)
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::ZFS::Event " << eid << ' ' << event_class
      pool.try { |name| io << " pool=" << name }
      io << '>'
    end
  end

  # A cursor over the kernel's ZFS event log (`zpool events`), opened with
  # `ZFS.events`. Each stream has its own position, starting at the oldest
  # event the kernel still keeps (or at the end with `from_end: true`).
  #
  # ```
  # FreeBSD::ZFS.events(from_end: true) do |events|
  #   events.each(follow: true) { |event| puts event.event_class }
  # end
  # ```
  class Events
    getter? closed : Bool = false
    # Events the kernel dropped before this stream read them (its event
    # log is bounded, `vfs.zfs.zevent.len_max`).
    getter dropped : Int64 = 0

    {% if flag?(:freebsd) %}
      @hdl = LibZFS::LibzfsHandle.null
      @fd = -1
    {% end %}

    # :nodoc:
    def initialize(from_end : Bool)
      {% if flag?(:freebsd) %}
        ZFS.available? || raise SystemError.new("libzfs_init", "libzfs_init: no access to /dev/zfs")
        # Its own libzfs handle: reading events must not hold the shared one.
        @hdl = LibZFS.libzfs_init
        raise Error.from_errno("libzfs_init", Errno.value, "/dev/zfs") if @hdl.null?
        LibZFS.libzfs_print_on_error(@hdl, 0)
        @fd = LibC.open("/dev/zfs", LibC::O_RDWR | LibC::O_CLOEXEC)
        if @fd < 0
          errno = Errno.value
          LibZFS.libzfs_fini(@hdl)
          raise Error.from_errno("open", errno, "/dev/zfs")
        end
        if from_end && LibZFS.zpool_events_seek(@hdl, LibZFS::ZEVENT_SEEK_END, @fd) != 0
          error = Error.from_libzfs("zpool_events_seek", @hdl)
          close
          raise error
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The next event, or nil when there is none yet.
    def next? : Event?
      raise SystemError.new("zpool_events_next", "event stream is closed") if @closed
      {% if flag?(:freebsd) %}
        nvl = LibNvpair::Nvlist.null
        dropped = 0
        ret = LibZFS.zpool_events_next(@hdl, pointerof(nvl), pointerof(dropped), LibZFS::ZEVENT_NONBLOCK, @fd)
        raise Error.from_libzfs("zpool_events_next", @hdl) unless ret == 0
        @dropped += dropped
        return if nvl.null?
        list = NvList.new(nvl, true)
        begin
          Event.from(list.to_h)
        ensure
          list.free
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The next event, waiting up to *timeout* (forever when nil) for one.
    # Polls every *interval* without blocking other fibers.
    def next(timeout : Time::Span? = nil, interval : Time::Span = 250.milliseconds) : Event?
      deadline = timeout.try { |span| Events.monotonic + span }
      loop do
        if event = next?
          return event
        end
        return if deadline && Events.monotonic >= deadline
        return if @closed
        sleep(deadline ? {interval, deadline - Events.monotonic}.min : interval)
      end
    end

    # Yields the pending events. With `follow: true` keeps waiting for new
    # ones (`zpool events -f`) until the stream is closed.
    def each(follow : Bool = false, interval : Time::Span = 250.milliseconds, & : Event ->) : Nil
      until @closed
        event = follow ? self.next(interval: interval) : next?
        break unless event
        yield event
      end
    end

    # All pending events.
    def to_a : Array(Event)
      events = [] of Event
      each { |event| events << event }
      events
    end

    # Closes the stream. Idempotent; a `next` waiting in another fiber
    # returns nil.
    def close : Nil
      return if @closed
      @closed = true
      {% if flag?(:freebsd) %}
        LibC.close(@fd)
        LibZFS.libzfs_fini(@hdl)
      {% end %}
    end

    # Closes the libzfs handle when the object is collected, but only in a
    # single-threaded build: a finalizer runs on any thread without the
    # libzfs lock, and libzfs shares allocator state between handles. In a
    # multi-threaded build call `close` yourself (or use the block forms).
    def finalize
      {% unless flag?(:preview_mt) || flag?(:execution_context) %}
        close
      {% end %}
    end

    # :nodoc:
    def self.monotonic : Time::Span
      seconds, nanoseconds = Crystal::System::Time.monotonic
      Time::Span.new(seconds: seconds, nanoseconds: nanoseconds)
    end
  end

  # Opens a stream over the ZFS event log (see `Events`). Needs access to
  # /dev/zfs (root).
  def self.events(*, from_end : Bool = false) : Events
    Events.new(from_end)
  end

  # Yields an event stream and closes it afterwards.
  def self.events(*, from_end : Bool = false, & : Events -> T) : T forall T
    stream = events(from_end: from_end)
    begin
      yield stream
    ensure
      stream.close
    end
  end

  # Clears the kernel's event log (`zpool events -c`) and returns how many
  # events were dropped.
  def self.clear_events : Int32
    {% if flag?(:freebsd) %}
      count = 0
      with_handle do |hdl|
        check("zpool_events_clear", hdl, LibZFS.zpool_events_clear(hdl, pointerof(count)))
      end
      count
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
