require "./lib_stat"

module FreeBSD::Host
  # Cumulative I/O counters of one devstat(9) device (a disk, a CD, a
  # pass-through node, ...) since the device was created (`Host.disk_counters`).
  #
  # Operations are split like devstat does: reads, writes, "frees" (BIO_DELETE,
  # TRIM) and "other" (flush, no data). Times are the summed duration of the
  # operations in seconds.
  record DiskCounters,
    name : String,
    unit : Int32,
    block_size : UInt32,
    # `devstat_type_flags` (`DEVSTAT_TYPE_*`).
    type_flags : Int32,
    bytes_read : UInt64,
    bytes_written : UInt64,
    bytes_freed : UInt64,
    reads : UInt64,
    writes : UInt64,
    frees : UInt64,
    others : UInt64,
    read_seconds : Float64,
    write_seconds : Float64,
    free_seconds : Float64,
    other_seconds : Float64,
    # Time the device had operations in flight (iostat `sb`).
    busy_seconds : Float64,
    # Operations started but not completed yet.
    queue_length : Int32 do
    # The device name with its unit (`ada0`, `nvd1`, `pass2`).
    def device : String
      "#{name}#{unit}"
    end

    DEVSTAT_TYPE_IF_MASK = 0x0f0
    DEVSTAT_TYPE_PASS    = 0x100

    # A pass-through node (`pass0`, the CAM view of a disk that is listed
    # again under its `ada`/`da` name).
    def passthrough? : Bool
      (type_flags & DEVSTAT_TYPE_PASS) != 0
    end

    # The bus the device sits on, from `DEVSTAT_TYPE_IF_*`.
    def interface : Symbol
      case type_flags & DEVSTAT_TYPE_IF_MASK
      when 0x010 then :scsi
      when 0x020 then :ide
      when 0x040 then :nvme
      else            :other
      end
    end

    def operations : UInt64
      reads + writes + frees + others
    end

    def bytes : UInt64
      bytes_read + bytes_written + bytes_freed
    end
  end

  # Rates of one device over the interval between two samples
  # (`DiskSampler#sample`), like `iostat -x`.
  record DiskUsage,
    name : String,
    unit : Int32,
    # The length of the interval the rates are over.
    interval : Time::Span,
    read_bytes_per_sec : Float64,
    write_bytes_per_sec : Float64,
    free_bytes_per_sec : Float64,
    reads_per_sec : Float64,
    writes_per_sec : Float64,
    frees_per_sec : Float64,
    others_per_sec : Float64,
    # Average duration of one operation of that kind in milliseconds
    # (iostat `ms/r`, `ms/w`, `ms/d`, `ms/o`); 0 when there were none.
    read_latency_ms : Float64,
    write_latency_ms : Float64,
    free_latency_ms : Float64,
    other_latency_ms : Float64,
    # Average duration over all operations (iostat `ms/t`).
    latency_ms : Float64,
    # Share of the interval with operations in flight, 0 to 100 (iostat `%b`).
    busy_percent : Float64,
    # Operations in flight at the end of the interval (iostat `qlen`).
    queue_length : Int32 do
    def device : String
      "#{name}#{unit}"
    end

    def bytes_per_sec : Float64
      read_bytes_per_sec + write_bytes_per_sec + free_bytes_per_sec
    end

    # Operations per second of all kinds (iostat `tps`).
    def ops_per_sec : Float64
      reads_per_sec + writes_per_sec + frees_per_sec + others_per_sec
    end

    # :nodoc:
    # The usage between two readings of the same device over `elapsed`
    # seconds. A counter that went backwards (the device was recreated)
    # counts as no activity.
    def self.between(before : DiskCounters, now : DiskCounters, elapsed : Float64) : DiskUsage
      per_sec = ->(a : UInt64, b : UInt64) { elapsed > 0 ? delta(a, b) / elapsed : 0.0 }
      latency = ->(sa : Float64, sb : Float64, oa : UInt64, ob : UInt64) do
        ops = delta(oa, ob)
        ops.zero? ? 0.0 : Math.max(sb - sa, 0.0) * 1000.0 / ops
      end
      total_ops = delta(before.operations, now.operations)
      total_time = Math.max(now.read_seconds - before.read_seconds, 0.0) +
                   Math.max(now.write_seconds - before.write_seconds, 0.0) +
                   Math.max(now.free_seconds - before.free_seconds, 0.0) +
                   Math.max(now.other_seconds - before.other_seconds, 0.0)
      busy = elapsed > 0 ? Math.max(now.busy_seconds - before.busy_seconds, 0.0) * 100.0 / elapsed : 0.0
      new(now.name, now.unit, Time::Span.new(nanoseconds: (elapsed * 1_000_000_000).to_i64),
        per_sec.call(before.bytes_read, now.bytes_read),
        per_sec.call(before.bytes_written, now.bytes_written),
        per_sec.call(before.bytes_freed, now.bytes_freed),
        per_sec.call(before.reads, now.reads),
        per_sec.call(before.writes, now.writes),
        per_sec.call(before.frees, now.frees),
        per_sec.call(before.others, now.others),
        latency.call(before.read_seconds, now.read_seconds, before.reads, now.reads),
        latency.call(before.write_seconds, now.write_seconds, before.writes, now.writes),
        latency.call(before.free_seconds, now.free_seconds, before.frees, now.frees),
        latency.call(before.other_seconds, now.other_seconds, before.others, now.others),
        total_ops.zero? ? 0.0 : total_time * 1000.0 / total_ops,
        Math.min(busy, 100.0),
        now.queue_length)
    end

    private def self.delta(before : UInt64, now : UInt64) : UInt64
      now > before ? now - before : 0_u64
    end
  end

  # Reads the cumulative I/O counters of every devstat device (what
  # `iostat -x -I` shows), in kernel order. Pass `passthrough: false` to
  # leave out the `pass*` nodes.
  def self.disk_counters(passthrough : Bool = true) : Array(DiskCounters)
    {% if flag?(:freebsd) %}
      stats = Pointer(LibHostStat::Statinfo).malloc(1)
      stats.value.dinfo = Pointer(LibHostStat::Devinfo).malloc(1)
      begin
        rc = LibHostStat.devstat_getdevs(nil, stats)
        if rc < 0
          message = String.new(LibHostStat.devstat_errbuf.to_unsafe).strip
          raise SystemError.new("disk_counters", "devstat_getdevs: #{message}")
        end
        info = stats.value.dinfo.value
        result = Array(DiskCounters).new(info.numdevs)
        info.numdevs.times do |i|
          dev = info.devices[i]
          counters = disk_counters_from(dev)
          result << counters if passthrough || !counters.passthrough?
        end
        result
      ensure
        mem = stats.value.dinfo.value.mem_ptr
        LibC.free(mem) unless mem.null?
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  {% if flag?(:freebsd) %}
    private def self.bintime_seconds(time : LibHostStat::Bintime) : Float64
      time.sec.to_f64 + time.frac.to_f64 / 18446744073709551616.0
    end

    private def self.disk_counters_from(dev : LibHostStat::Devstat) : DiskCounters
      # transaction flags: 0 no data (other), 1 read, 2 write, 3 free
      DiskCounters.new(
        name: String.new(dev.device_name.to_unsafe),
        unit: dev.unit_number,
        block_size: dev.block_size,
        type_flags: dev.device_type,
        bytes_read: dev.bytes[1],
        bytes_written: dev.bytes[2],
        bytes_freed: dev.bytes[3],
        reads: dev.operations[1],
        writes: dev.operations[2],
        frees: dev.operations[3],
        others: dev.operations[0],
        read_seconds: bintime_seconds(dev.duration[1]),
        write_seconds: bintime_seconds(dev.duration[2]),
        free_seconds: bintime_seconds(dev.duration[3]),
        other_seconds: bintime_seconds(dev.duration[0]),
        busy_seconds: bintime_seconds(dev.busy_time),
        queue_length: (dev.start_count &- dev.end_count).to_i32!)
    end
  {% end %}

  # A `DiskSampler` primed now; call `sample` after some time to get the
  # rates (see `DiskSampler`).
  def self.disks(passthrough : Bool = true) : DiskSampler
    DiskSampler.new(passthrough)
  end

  # Measures per-disk throughput, IOPS, busy share and latency from the
  # devstat counters, between two calls, like iostat(8) does with `-w`.
  #
  # The sampler is primed when it is created; `sample` returns the rates
  # since the previous call (or since creation). A device that appeared in
  # between counts from zero, one that disappeared is left out.
  #
  # ```
  # disks = FreeBSD::Host::DiskSampler.new
  # sleep 1.second
  # disks.sample.each do |disk|
  #   puts "#{disk.device} #{(disk.read_bytes_per_sec / 1024).round(1)} KB/s read " \
  #        "#{disk.busy_percent.round}% busy #{disk.latency_ms.round(1)} ms"
  # end
  # ```
  class DiskSampler
    getter? passthrough : Bool
    @last : Hash(String, DiskCounters)
    @at : Time::Instant

    def initialize(@passthrough : Bool = true)
      @last = index(Host.disk_counters(@passthrough))
      @at = Time.instant
    end

    # The rates since the previous call, one `DiskUsage` per device in
    # kernel order. Intervals shorter than a few milliseconds are coarse.
    def sample : Array(DiskUsage)
      current = Host.disk_counters(@passthrough)
      now = Time.instant
      elapsed = (now - @at).total_seconds
      usage = current.map do |counters|
        before = @last[counters.device]? || DiskCounters.new(
          counters.name, counters.unit, counters.block_size, counters.type_flags,
          0_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0.0, 0.0, 0.0, 0.0, 0.0, 0)
        DiskUsage.between(before, counters, elapsed)
      end
      @last = index(current)
      @at = now
      usage
    end

    private def index(counters : Array(DiskCounters)) : Hash(String, DiskCounters)
      counters.to_h { |item| {item.device, item} }
    end
  end
end
