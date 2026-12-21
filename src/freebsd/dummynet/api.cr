module FreeBSD::Dummynet
  # The highest pipe, queue and scheduler number.
  MAX_NUMBER = 65535

  # The longest pipe delay the kernel accepts.
  MAX_DELAY = 10.seconds

  # Scheduler types and the kernel's name for them.
  SCHEDULER_TYPES = {
    fifo:     "FIFO",
    wf2qp:    "WF2Q+",
    qfq:      "QFQ",
    rr:       "RR",
    prio:     "PRIO",
    fq_codel: "FQ_CODEL",
    fq_pie:   "FQ_PIE",
  }

  # True when dummynet is in the kernel (`kldload dummynet`). Works without
  # root.
  def self.available? : Bool
    {% if flag?(:freebsd) %}
      value = 0
      size = LibC::SizeT.new(sizeof(Int32))
      LibC.sysctlbyname("net.inet.ip.dummynet.hash_size", pointerof(value).as(Void*), pointerof(size), nil, 0) == 0
    {% else %}
      false
    {% end %}
  end

  # Creates or replaces pipe *number* (`dnctl pipe N config …`): a link of
  # *bandwidth* bits per second (0: unlimited) that delays every packet by
  # *delay* (up to 10 s), with a FIFO queue in front of it.
  #
  # - `burst`: bytes sent at full speed after the link was idle
  # - `queue_size`: queue length in packets (kernel default 50), or
  #   `queue_bytes` in bytes; the kernel clamps both to its limits
  #   (`net.inet.ip.dummynet.pipe_slot_limit` / `pipe_byte_limit`)
  # - `packet_loss`: probability (0..1) of dropping a packet at random
  # - `mask`: one queue and link per masked flow (`mask dst-ip 0xffffffff`)
  # - `red` / `aqm`: RED, or CoDel/PIE, instead of tail drop; `ecn` marks
  #   instead of dropping with them
  # - `no_error`: drops are not reported to the sending socket
  #
  # Needs root.
  #
  # ```
  # FreeBSD::Dummynet.configure_pipe(1, bandwidth: 10_000_000, delay: 40.milliseconds, packet_loss: 0.01)
  # ```
  def self.configure_pipe(number : Int, *, bandwidth : Int = 0, delay : Time::Span = Time::Span.zero,
                          burst : Int = 0, queue_size : Int? = nil, queue_bytes : Int? = nil,
                          packet_loss : Float = 0.0, mask : Mask? = nil, buckets : Int? = nil,
                          red : Red? = nil, aqm : Aqm? = nil, ecn : Bool = false,
                          no_error : Bool = false) : Pipe
    op = "configure pipe #{number}"
    nr = check_number(op, number)
    check_range(op, "bandwidth", bandwidth, UInt32::MAX)
    check_range(op, "burst", burst, (1_u64 << 48) - 1)
    unless Time::Span.zero <= delay <= MAX_DELAY
      raise InvalidError.new(op, "#{op}: delay must be 0..#{MAX_DELAY}, not #{delay}")
    end
    check_range(op, "buckets", buckets, Int32::MAX) if buckets
    {% if flag?(:freebsd) %}
      sch_extra = extra_parms(nil)
      sch = LibDummynet::DnSch.new
      sch.oid = oid(LibDummynet::DN_SCH, sizeof(LibDummynet::DnSch))
      sch.sched_nr = nr
      sch.flags = LibDummynet::DN_PIPE_CMD
      if mask
        sch.sched_mask = mask_struct(mask)
        sch.flags |= LibDummynet::DN_HAVE_MASK
      end
      sch.buckets = (buckets || 0).to_u32
      link = LibDummynet::DnLink.new
      link.oid = oid(LibDummynet::DN_LINK, sizeof(LibDummynet::DnLink))
      link.link_nr = nr.to_i32
      link.bandwidth = bandwidth.to_u32
      link.delay = delay.total_milliseconds.to_i32
      link.burst = burst.to_u64
      fs = flowset(op, nr + 2 * LibDummynet::DN_MAX_ID, nr + LibDummynet::DN_MAX_ID, queue_size, queue_bytes,
        packet_loss, red, aqm, ecn, no_error)
      send(op, command(LibDummynet::DN_CMD_CONFIG), struct_bytes(sch_extra), struct_bytes(sch),
        struct_bytes(link), struct_bytes(extra_parms(aqm)), struct_bytes(fs))
      pipe?(number) || raise NotFoundError.new(op, "#{op}: pipe is missing after configuring it")
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Creates or replaces queue *number* (`dnctl queue N config …`, a
  # flowset): splits traffic into flows by *mask* and feeds each flow to
  # *scheduler* (pipe N's scheduler is number N) with *weight* (1..100, for
  # WF2Q+, QFQ and RR), *lmax* (QFQ's maximum packet size) or *priority*
  # (0..9, for PRIO). The scheduler must exist. Queue options are those of
  # `configure_pipe`. Needs root.
  #
  # ```
  # FreeBSD::Dummynet.configure_queue(10, scheduler: 1, weight: 30, mask: Dummynet::Mask.new(dst_ip: 0xffffffff))
  # ```
  def self.configure_queue(number : Int, *, scheduler : Int, weight : Int? = nil, lmax : Int? = nil,
                           priority : Int? = nil, queue_size : Int? = nil, queue_bytes : Int? = nil,
                           packet_loss : Float = 0.0, mask : Mask? = nil, buckets : Int? = nil,
                           red : Red? = nil, aqm : Aqm? = nil, ecn : Bool = false,
                           no_error : Bool = false) : Queue
    op = "configure queue #{number}"
    nr = check_number(op, number)
    sched_nr = check_number(op, scheduler)
    check_range(op, "weight", weight, 100, 1) if weight
    check_range(op, "lmax", lmax, Int32::MAX) if lmax
    check_range(op, "priority", priority, 9) if priority
    check_range(op, "buckets", buckets, Int32::MAX) if buckets
    {% if flag?(:freebsd) %}
      fs = flowset(op, nr, sched_nr, queue_size, queue_bytes, packet_loss, red, aqm, ecn, no_error)
      unless scheduler?(scheduler.to_i32)
        raise NotFoundError.new(op, "#{op}: scheduler #{scheduler} does not exist")
      end
      fs.par = StaticArray[weight.try(&.to_i32) || -1, lmax.try(&.to_i32) || -1, priority.try(&.to_i32) || -1, -1]
      if mask
        fs.flow_mask = mask_struct(mask)
        fs.flags |= LibDummynet::DN_HAVE_MASK
      end
      fs.buckets = (buckets || 0).to_u32
      send(op, command(LibDummynet::DN_CMD_CONFIG), struct_bytes(extra_parms(aqm)), struct_bytes(fs))
      queue?(number) || raise NotFoundError.new(op, "#{op}: queue is missing after configuring it")
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Creates or replaces scheduler *number* (`dnctl sched N config …`) of
  # *type* (`:wf2qp`, the default, `:fifo`, `:qfq`, `:rr`, `:prio`,
  # `:fq_codel`, `:fq_pie`), sending on a link like a pipe's. `params`
  # tunes `fq_codel` / `fq_pie` (and implies the type). With a *mask*,
  # each masked flow gets its own scheduler instance and link. Needs root.
  #
  # ```
  # FreeBSD::Dummynet.configure_scheduler(2, type: :qfq, bandwidth: 100_000_000)
  # FreeBSD::Dummynet.configure_scheduler(3, params: Dummynet::FqCodel.new(target: 5.milliseconds))
  # ```
  def self.configure_scheduler(number : Int, *, type : Symbol | String? = nil,
                               params : SchedulerParams? = nil, mask : Mask? = nil,
                               buckets : Int? = nil, bandwidth : Int = 0,
                               delay : Time::Span = Time::Span.zero, burst : Int = 0) : Scheduler
    op = "configure scheduler #{number}"
    nr = check_number(op, number)
    name = scheduler_name(op, type, params)
    check_range(op, "bandwidth", bandwidth, UInt32::MAX)
    check_range(op, "burst", burst, (1_u64 << 48) - 1)
    unless Time::Span.zero <= delay <= MAX_DELAY
      raise InvalidError.new(op, "#{op}: delay must be 0..#{MAX_DELAY}, not #{delay}")
    end
    check_range(op, "buckets", buckets, Int32::MAX) if buckets
    {% if flag?(:freebsd) %}
      sch = LibDummynet::DnSch.new
      sch.oid = oid(LibDummynet::DN_SCH, sizeof(LibDummynet::DnSch))
      sch.sched_nr = nr
      sch.name = name_bytes(name)
      if mask
        sch.sched_mask = mask_struct(mask)
        sch.flags |= LibDummynet::DN_HAVE_MASK
      end
      sch.buckets = (buckets || 0).to_u32
      fs = flowset(op, nr + LibDummynet::DN_MAX_ID, nr, nil, nil, 0.0, nil, nil, false, false)
      send(op, command(LibDummynet::DN_CMD_CONFIG), struct_bytes(extra_parms(params)), struct_bytes(sch),
        struct_bytes(extra_parms(nil)), struct_bytes(fs))
      # The link: a pipe-style config of the same number would replace the
      # scheduler with WF2Q+, so set it on its own.
      link = LibDummynet::DnLink.new
      link.oid = oid(LibDummynet::DN_LINK, sizeof(LibDummynet::DnLink))
      link.link_nr = nr.to_i32
      link.bandwidth = bandwidth.to_u32
      link.delay = delay.total_milliseconds.to_i32
      link.burst = burst.to_u64
      send(op, command(LibDummynet::DN_CMD_CONFIG), struct_bytes(link))
      scheduler?(number) || raise NotFoundError.new(op, "#{op}: scheduler is missing after configuring it")
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # All pipes (`dnctl pipe show`), with their flows. Needs root.
  def self.pipes : Array(Pipe)
    {% if flag?(:freebsd) %}
      parse_pipes(fetch("pipes", LibDummynet::DN_LINK, 1_u32 + LibDummynet::DN_MAX_ID, MAX_NUMBER.to_u32 + LibDummynet::DN_MAX_ID))
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Pipe *number*, or nil.
  def self.pipe?(number : Int) : Pipe?
    {% if flag?(:freebsd) %}
      return unless 1 <= number <= MAX_NUMBER
      id = number.to_u32 + LibDummynet::DN_MAX_ID
      parse_pipes(fetch("pipe #{number}", LibDummynet::DN_LINK, id, id)).first?
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Pipe *number*; raises `NotFoundError` when there is none.
  def self.pipe(number : Int) : Pipe
    pipe?(number) || raise NotFoundError.new("pipe #{number}", "pipe #{number} does not exist")
  end

  # All queues (`dnctl queue show`), with their flows. Needs root.
  def self.queues : Array(Queue)
    {% if flag?(:freebsd) %}
      parse_queues(fetch("queues", LibDummynet::DN_FS, 1_u32, MAX_NUMBER.to_u32))
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Queue *number*, or nil.
  def self.queue?(number : Int) : Queue?
    {% if flag?(:freebsd) %}
      return unless 1 <= number <= MAX_NUMBER
      parse_queues(fetch("queue #{number}", LibDummynet::DN_FS, number.to_u32, number.to_u32)).first?
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Queue *number*; raises `NotFoundError` when there is none.
  def self.queue(number : Int) : Queue
    queue?(number) || raise NotFoundError.new("queue #{number}", "queue #{number} does not exist")
  end

  # All schedulers (`dnctl sched show`), including those of pipes, with
  # their instances. Needs root.
  def self.schedulers : Array(Scheduler)
    {% if flag?(:freebsd) %}
      parse_schedulers(fetch("schedulers", LibDummynet::DN_SCH, 1_u32, MAX_NUMBER.to_u32))
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Scheduler *number*, or nil.
  def self.scheduler?(number : Int) : Scheduler?
    {% if flag?(:freebsd) %}
      return unless 1 <= number <= MAX_NUMBER
      parse_schedulers(fetch("scheduler #{number}", LibDummynet::DN_SCH, number.to_u32, number.to_u32)).first?
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Scheduler *number*; raises `NotFoundError` when there is none.
  def self.scheduler(number : Int) : Scheduler
    scheduler?(number) || raise NotFoundError.new("scheduler #{number}", "scheduler #{number} does not exist")
  end

  # Deletes pipe *number* with its scheduler and queue (`dnctl pipe N
  # delete`). Queues attached to it stay, detached. Needs root.
  def self.delete_pipe(number : Int) : Nil
    {% if flag?(:freebsd) %}
      op = "delete pipe #{number}"
      pipe?(number) || raise NotFoundError.new(op, "#{op}: pipe does not exist")
      delete(op, LibDummynet::DN_LINK, number)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Deletes queue *number* (`dnctl queue N delete`). Needs root.
  def self.delete_queue(number : Int) : Nil
    {% if flag?(:freebsd) %}
      op = "delete queue #{number}"
      queue?(number) || raise NotFoundError.new(op, "#{op}: queue does not exist")
      delete(op, LibDummynet::DN_FS, number)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Deletes scheduler *number* and its link. Pipe N's scheduler is
  # number N, so this deletes that pipe as well. (dnctl's `sched N delete`
  # asks for a delete the kernel does not implement; this deletes it the
  # way `pipe N delete` does.) Needs root.
  def self.delete_scheduler(number : Int) : Nil
    {% if flag?(:freebsd) %}
      op = "delete scheduler #{number}"
      scheduler?(number) || raise NotFoundError.new(op, "#{op}: scheduler does not exist")
      delete(op, LibDummynet::DN_LINK, number)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Deletes every pipe, queue and scheduler (`dnctl -f flush`). Needs
  # root.
  def self.flush : Nil
    {% if flag?(:freebsd) %}
      send("flush", command(LibDummynet::DN_CMD_FLUSH))
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  private def self.check_number(op : String, number : Int) : UInt32
    unless 1 <= number <= MAX_NUMBER
      raise InvalidError.new(op, "#{op}: numbers are 1..#{MAX_NUMBER}, not #{number}")
    end
    number.to_u32
  end

  private def self.check_range(op : String, what : String, value : Int, max : Int, min : Int = 0) : Nil
    return if min <= value <= max
    raise InvalidError.new(op, "#{op}: #{what} must be #{min}..#{max}, not #{value}")
  end

  private def self.scheduler_name(op : String, type : Symbol | String?, params : SchedulerParams?) : String
    implied = case params
              in FqCodel then "FQ_CODEL"
              in FqPie   then "FQ_PIE"
              in Nil     then nil
              end
    name = case type
           in Nil    then implied || "WF2Q+"
           in Symbol then SCHEDULER_TYPES[type]? || raise InvalidError.new(op, "#{op}: unknown scheduler type #{type.inspect} (#{SCHEDULER_TYPES.keys.join(", ")})")
           in String then type.upcase
           end
    if implied && name != implied
      raise InvalidError.new(op, "#{op}: #{params.class.name.split("::").last} parameters need type #{implied}, not #{name}")
    end
    raise InvalidError.new(op, "#{op}: scheduler type #{name.inspect} is too long") if name.bytesize >= 16
    name
  end

  {% if flag?(:freebsd) %}
    private def self.oid(type : UInt8, len : Int, id : UInt32 = 0_u32, subtype : UInt8 = 0_u8) : LibDummynet::DnId
      oid = LibDummynet::DnId.new
      oid.len = len.to_u16
      oid.type = type
      oid.subtype = subtype
      oid.id = id
      oid
    end

    # A command header (the first object of every request); *len* covers
    # its argument too.
    private def self.command(type : UInt8, subtype : UInt8 = 0_u8, len : Int = sizeof(LibDummynet::DnId)) : Bytes
      struct_bytes(oid(type, len, LibDummynet::DN_API_VERSION.to_u32, subtype))
    end

    private def self.struct_bytes(value : T) : Bytes forall T
      bytes = Bytes.new(sizeof(T))
      bytes.copy_from(pointerof(value).as(UInt8*), sizeof(T))
      bytes
    end

    private def self.name_bytes(name : String) : UInt8[16]
      bytes = StaticArray(UInt8, 16).new(0_u8)
      bytes.to_unsafe.copy_from(name.to_unsafe, {name.bytesize, 15}.min)
      bytes
    end

    # A DN_TEXT object carrying AQM or scheduler parameters (or none).
    private def self.extra_parms(params : Aqm | SchedulerParams | Nil) : LibDummynet::DnExtraParms
      ep = LibDummynet::DnExtraParms.new
      subtype = params.is_a?(Aqm) ? LibDummynet::DN_AQM_PARAMS : params ? LibDummynet::DN_SCH_PARAMS : 0_u8
      ep.oid = oid(LibDummynet::DN_TEXT, sizeof(LibDummynet::DnExtraParms), subtype: subtype)
      return ep unless params
      ep.name = name_bytes(params.kernel_name)
      ep.par = params.to_par
      ep
    end

    private def self.mask_struct(mask : Mask) : LibDummynet::IpfwFlowId
      id = LibDummynet::IpfwFlowId.new
      id.src_ip = mask.src_ip
      id.dst_ip = mask.dst_ip
      id.src_port = mask.src_port
      id.dst_port = mask.dst_port
      id.proto = mask.proto
      id.src_ip6 = prefix_bytes(mask.src_ip6)
      id.dst_ip6 = prefix_bytes(mask.dst_ip6)
      id.flow_id6 = mask.flow_id
      id.extra = mask.queue? ? UInt32::MAX : 0_u32
      id.addr_type = mask.ipv6? ? 6_u8 : (mask.src_ip | mask.dst_ip).zero? ? 0_u8 : 4_u8
      id
    end

    private def self.prefix_bytes(length : Int32) : UInt8[16]
      bytes = StaticArray(UInt8, 16).new(0_u8)
      16.times do |i|
        bits = (length - i * 8).clamp(0, 8)
        bytes[i] = (0xff_u32 << (8 - bits)).to_u8!
      end
      bytes
    end

    private def self.flowset(op : String, fs_nr : UInt32, sched_nr : UInt32, queue_size : Int?, queue_bytes : Int?,
                             packet_loss : Float, red : Red?, aqm : Aqm?, ecn : Bool, no_error : Bool) : LibDummynet::DnFs
      raise InvalidError.new(op, "#{op}: give queue_size or queue_bytes, not both") if queue_size && queue_bytes
      raise InvalidError.new(op, "#{op}: give red or aqm, not both") if red && aqm
      raise InvalidError.new(op, "#{op}: ecn needs red or aqm") if ecn && !red && !aqm
      unless 0.0 <= packet_loss <= 1.0
        raise InvalidError.new(op, "#{op}: packet_loss must be 0..1, not #{packet_loss}")
      end
      fs = LibDummynet::DnFs.new
      fs.oid = oid(LibDummynet::DN_FS, sizeof(LibDummynet::DnFs))
      fs.fs_nr = fs_nr
      fs.sched_nr = sched_nr
      fs.par = StaticArray(Int32, 4).new(-1)
      if bytes = queue_bytes
        check_range(op, "queue_bytes", bytes, Int32::MAX)
        fs.qsize = bytes.to_i32
        fs.flags |= LibDummynet::DN_QSIZE_BYTES
      elsif slots = queue_size
        check_range(op, "queue_size", slots, Int32::MAX)
        fs.qsize = slots.to_i32
      end
      plr = StaticArray(Int32, 4).new(0)
      plr[0] = (packet_loss * Int32::MAX).to_i32
      fs.plr = plr
      fs.flags |= LibDummynet::DN_NOERROR if no_error
      fs.flags |= LibDummynet::DN_IS_ECN if ecn
      if red
        unless 0.0 < red.weight <= 1.0 && 0.0 <= red.max_probability <= 1.0
          raise InvalidError.new(op, "#{op}: red weight must be 0..1 (not 0) and max_probability 0..1")
        end
        if red.max_threshold <= 0 || red.min_threshold < 0 ||
           (ecn ? red.min_threshold > red.max_threshold : red.min_threshold >= red.max_threshold)
          raise InvalidError.new(op, "#{op}: red needs 0 <= min_threshold < max_threshold")
        end
        fs.flags |= LibDummynet::DN_IS_RED
        fs.flags |= LibDummynet::DN_IS_GENTLE_RED if red.gentle
        fs.w_q = (red.weight * (1 << LibDummynet::SCALE_RED)).to_i32
        fs.min_th = red.min_threshold
        fs.max_th = red.max_threshold
        fs.max_p = (red.max_probability * (1 << LibDummynet::SCALE_RED)).to_i32
      end
      fs.flags |= LibDummynet::DN_IS_AQM if aqm
      fs
    end

    # A kernel name field as a String, bounded by the field size (the kernel
    # does not promise a terminating NUL).
    private def self.cstring(name : StaticArray(UInt8, N)) : String forall N
      String.new(name.to_unsafe, name.index(0_u8) || N)
    end

    private def self.with_socket(op : String, &)
      fd = LibC.socket(LibC::AF_INET, LibC::SOCK_RAW | LibC::SOCK_CLOEXEC, LibC::IPPROTO_RAW)
      raise Error.from_errno(op) if fd < 0
      begin
        yield fd
      ensure
        LibC.close(fd)
      end
    end

    private def self.send(op : String, *parts : Bytes) : Nil
      buffer = IO::Memory.new
      parts.each { |part| buffer.write(part) }
      bytes = buffer.to_slice
      with_socket(op) do |fd|
        if LibC.setsockopt(fd, LibC::IPPROTO_IP, LibDummynet::IP_DUMMYNET3, bytes.to_unsafe.as(Void*), LibC::SocklenT.new(bytes.size)) != 0
          errno = Errno.value
          # config_fs failing (e.g. a queue without its scheduler) comes
          # back as 1, i.e. EPERM, also for root.
          if errno == Errno::EPERM && LibC.getuid == 0
            raise InvalidError.new(op, "#{op}: the kernel rejected the configuration", errno)
          end
          raise Error.from_errno(op, errno)
        end
      end
    end

    private def self.delete(op : String, subtype : UInt8, number : Int) : Nil
      # The kernel reads the number as a uintptr_t after the header.
      arg = number.to_u64
      send(op, command(LibDummynet::DN_CMD_DELETE, subtype, sizeof(LibDummynet::DnId) + sizeof(UInt64)), struct_bytes(arg))
    end

    private def self.getsockopt(op : String, request : Bytes, size : Int) : Bytes
      buffer = Bytes.new(size)
      buffer.copy_from(request)
      length = LibC::SocklenT.new(size)
      with_socket(op) do |fd|
        if LibC.getsockopt(fd, LibC::IPPROTO_IP, LibDummynet::IP_DUMMYNET3, buffer.to_unsafe.as(Void*), pointerof(length)) != 0
          raise Error.from_errno(op)
        end
      end
      buffer[0, length]
    end

    # The objects of a `DN_CMD_GET` for numbers *first*..*last*, growing the
    # buffer until the answer fits.
    private def self.fetch(op : String, subtype : UInt8, first : UInt32, last : UInt32) : Bytes
      request = IO::Memory.new
      request.write(command(LibDummynet::DN_CMD_GET, subtype, sizeof(LibDummynet::DnId) + 8))
      request.write_bytes(first, IO::ByteFormat::SystemEndian)
      request.write_bytes(last, IO::ByteFormat::SystemEndian)
      largest = {sizeof(LibDummynet::DnFs), sizeof(LibDummynet::DnSch), sizeof(LibDummynet::DnFlow)}.max
      size = 16384
      loop do
        reply = getsockopt(op, request.to_slice, size)
        return reply if reply.size + largest <= size || size >= 64 * 1024 * 1024
        size *= 2
      end
    end

    private def self.each_object(reply : Bytes, & : LibDummynet::DnId, Bytes ->) : Nil
      offset = 0
      while offset + sizeof(LibDummynet::DnId) <= reply.size
        header = reply[offset, sizeof(LibDummynet::DnId)].to_unsafe.as(LibDummynet::DnId*).value
        break if header.len < sizeof(LibDummynet::DnId) || offset + header.len > reply.size
        yield header, reply[offset, header.len]
        offset += header.len
      end
    end

    private def self.read(bytes : Bytes, type : T.class) : T forall T
      value = uninitialized T
      pointerof(value).as(UInt8*).clear(sizeof(T))
      pointerof(value).as(UInt8*).copy_from(bytes.to_unsafe, {bytes.size, sizeof(T)}.min)
      value
    end

    private def self.parse_mask(id : LibDummynet::IpfwFlowId) : Mask
      Mask.new(src_ip: id.src_ip, dst_ip: id.dst_ip, src_port: id.src_port, dst_port: id.dst_port,
        proto: id.proto, src_ip6: prefix_length(id.src_ip6), dst_ip6: prefix_length(id.dst_ip6),
        flow_id: id.flow_id6 & 0xfffff, queue: id.extra != 0)
    end

    private def self.prefix_length(bytes : UInt8[16]) : Int32
      length = 0
      bytes.each do |byte|
        ones = (~byte).leading_zeros_count.to_i32
        length += ones
        break unless ones == 8
      end
      length
    end

    private def self.parse_flow(bytes : Bytes) : Flow
      flow = read(bytes, LibDummynet::DnFlow)
      id = flow.fid
      source, destination = if id.addr_type == 6
                              {ip6(id.src_ip6, id.src_port), ip6(id.dst_ip6, id.dst_port)}
                            else
                              {ip4(id.src_ip, id.src_port), ip4(id.dst_ip, id.dst_port)}
                            end
      Flow.new(flow.oid.id, id.proto, source, destination, id.flow_id6, flow.tot_pkts, flow.tot_bytes,
        flow.length, flow.len_bytes, flow.drops)
    end

    private def self.ip4(address : UInt32, port : UInt16) : Socket::IPAddress
      Socket::IPAddress.v4((address >> 24).to_u8!, (address >> 16).to_u8!, (address >> 8).to_u8!, address.to_u8!, port: port)
    end

    private def self.ip6(bytes : UInt8[16], port : UInt16) : Socket::IPAddress
      words = StaticArray(UInt16, 8).new { |i| (bytes[i * 2].to_u16 << 8) | bytes[i * 2 + 1] }
      Socket::IPAddress.v6(words, port)
    end

    private def self.queue_size(fs : LibDummynet::DnFs) : QueueSize
      QueueSize.new(fs.qsize, fs.flags & LibDummynet::DN_QSIZE_BYTES != 0)
    end

    private def self.red(fs : LibDummynet::DnFs) : Red?
      return if fs.flags & LibDummynet::DN_IS_RED == 0
      scale = (1 << LibDummynet::SCALE_RED).to_f
      Red.new(fs.w_q / scale, fs.min_th, fs.max_th, fs.max_p / scale, fs.flags & LibDummynet::DN_IS_GENTLE_RED != 0)
    end

    private def self.mask?(flags : UInt32, id : LibDummynet::IpfwFlowId) : Mask?
      flags & LibDummynet::DN_HAVE_MASK != 0 ? parse_mask(id) : nil
    end

    # The parameters of a flowset's AQM or a scheduler (DN_AQM_PARAMS /
    # DN_SCH_PARAMS), or nil when it has none.
    private def self.extra(op : String, subtype : UInt8, nr : UInt32) : LibDummynet::DnExtraParms?
      ep = LibDummynet::DnExtraParms.new
      ep.oid = oid(LibDummynet::DN_CMD_GET, sizeof(LibDummynet::DnExtraParms), LibDummynet::DN_API_VERSION.to_u32, subtype)
      ep.nr = nr
      reply = getsockopt(op, struct_bytes(ep), sizeof(LibDummynet::DnExtraParms))
      result = read(reply, LibDummynet::DnExtraParms)
      result.name[0].zero? ? nil : result
    end

    private def self.aqm(fs : LibDummynet::DnFs) : Aqm?
      return if fs.flags & LibDummynet::DN_IS_AQM == 0
      ep = extra("aqm of #{fs.fs_nr}", LibDummynet::DN_AQM_PARAMS, fs.fs_nr) || return
      case cstring(ep.name).downcase
      when Codel::NAME then Codel.from_par(ep.par)
      when Pie::NAME   then Pie.from_par(ep.par)
      end
    end

    private def self.scheduler_params(sch : LibDummynet::DnSch, type : String) : SchedulerParams?
      return unless type == "FQ_CODEL" || type == "FQ_PIE"
      ep = extra("scheduler #{sch.sched_nr}", LibDummynet::DN_SCH_PARAMS, sch.sched_nr) || return
      type == "FQ_CODEL" ? FqCodel.from_par(ep.par) : FqPie.from_par(ep.par)
    end

    # One pipe or scheduler's objects: LINK, [PROFILE], [FS], SCH, TEXT
    # (its queues), FLOW (instances).
    private record Group, link : LibDummynet::DnLink, fs : LibDummynet::DnFs?, sch : LibDummynet::DnSch?,
      queues : Array(Int32), flows : Array(Flow)

    private def self.groups(reply : Bytes) : Array(Group)
      groups = [] of Group
      each_object(reply) do |header, bytes|
        case header.type
        when LibDummynet::DN_LINK
          groups << Group.new(read(bytes, LibDummynet::DnLink), nil, nil, [] of Int32, [] of Flow)
        when LibDummynet::DN_FS
          groups[-1] = groups[-1].copy_with(fs: read(bytes, LibDummynet::DnFs)) unless groups.empty?
        when LibDummynet::DN_SCH
          groups[-1] = groups[-1].copy_with(sch: read(bytes, LibDummynet::DnSch)) unless groups.empty?
        when LibDummynet::DN_TEXT
          next if groups.empty?
          count = (bytes.size - sizeof(LibDummynet::DnId)) // 4
          count.times do |i|
            groups[-1].queues << IO::ByteFormat::SystemEndian.decode(UInt32, bytes[sizeof(LibDummynet::DnId) + i * 4, 4]).to_i32
          end
        when LibDummynet::DN_FLOW
          groups[-1].flows << parse_flow(bytes) unless groups.empty?
        end
      end
      groups
    end

    private def self.parse_pipes(reply : Bytes) : Array(Pipe)
      groups(reply).compact_map do |group|
        fs = group.fs || next
        sch = group.sch || next
        link = group.link
        Pipe.new(link.link_nr % LibDummynet::DN_MAX_ID, link.bandwidth, link.delay.milliseconds, link.burst,
          queue_size(fs), fs.plr[0] / Int32::MAX.to_f, mask?(sch.flags, sch.sched_mask), sch.buckets,
          red(fs), aqm(fs), fs.flags & LibDummynet::DN_IS_ECN != 0, fs.flags & LibDummynet::DN_NOERROR != 0,
          group.flows)
      end
    end

    private def self.parse_schedulers(reply : Bytes) : Array(Scheduler)
      groups(reply).compact_map do |group|
        sch = group.sch || next
        link = group.link
        type = cstring(sch.name)
        Scheduler.new(sch.sched_nr.to_i32, type, mask?(sch.flags, sch.sched_mask), sch.buckets, sch.oid.id,
          link.bandwidth, link.delay.milliseconds, link.burst, group.queues, scheduler_params(sch, type), group.flows)
      end
    end

    private def self.parse_queues(reply : Bytes) : Array(Queue)
      found = [] of {LibDummynet::DnFs, Array(Flow)}
      each_object(reply) do |header, bytes|
        case header.type
        when LibDummynet::DN_FS   then found << {read(bytes, LibDummynet::DnFs), [] of Flow}
        when LibDummynet::DN_FLOW then found[-1][1] << parse_flow(bytes) unless found.empty?
        end
      end
      found.map do |fs, flows|
        Queue.new(fs.fs_nr.to_i32, fs.sched_nr.to_i32, fs.par[0], fs.par[1], fs.par[2], queue_size(fs),
          fs.plr[0] / Int32::MAX.to_f, mask?(fs.flags, fs.flow_mask), fs.buckets, red(fs), aqm(fs),
          fs.flags & LibDummynet::DN_IS_ECN != 0, fs.flags & LibDummynet::DN_NOERROR != 0, flows)
      end
    end
  {% end %}
end
