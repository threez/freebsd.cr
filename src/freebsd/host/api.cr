module FreeBSD::Host
  # Physical memory and swap in bytes at one moment (`Host.memory`).
  #
  # The page counters come from `vm.stats.vm.v_*_count` times the page
  # size. ZFS's ARC counts as `wired`, like in top(1).
  record Memory,
    total : UInt64,
    page_size : UInt64,
    free : UInt64,
    active : UInt64,
    inactive : UInt64,
    laundry : UInt64,
    wired : UInt64,
    swap_total : UInt64,
    swap_used : UInt64 do
    # Memory that can be handed out without paging: free plus inactive
    # (clean, reclaimable) pages.
    def available : UInt64
      free + inactive
    end

    # What is in use: `total - available`.
    def used : UInt64
      total > available ? total - available : 0_u64
    end

    def swap_free : UInt64
      swap_total > swap_used ? swap_total - swap_used : 0_u64
    end

    # `used` as a percentage of `total`.
    def used_percent : Float64
      total.zero? ? 0.0 : used * 100.0 / total
    end

    # `swap_used` as a percentage of `swap_total` (0 without swap).
    def swap_used_percent : Float64
      swap_total.zero? ? 0.0 : swap_used * 100.0 / swap_total
    end
  end

  # The load averages (`vm.loadavg`, `uptime(1)`).
  record Load, one : Float64, five : Float64, fifteen : Float64 do
    def to_a : Array(Float64)
      [one, five, fifteen]
    end
  end

  private CLOCK_UPTIME = 5 # <sys/_clock_id.h>

  # Physical memory and swap.
  def self.memory : Memory
    {% if flag?(:freebsd) %}
      page = Sysctl.get_u64("vm.stats.vm.v_page_size")
      pages = ->(name : String) { Sysctl.get_u64("vm.stats.vm.v_#{name}_count") * page }
      swap_total, swap_used = swap
      Memory.new(
        total: Sysctl.get_u64("hw.physmem"),
        page_size: page,
        free: pages.call("free"),
        active: pages.call("active"),
        inactive: pages.call("inactive"),
        laundry: pages.call("laundry"),
        wired: pages.call("wire"),
        swap_total: swap_total,
        swap_used: swap_used)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The 1, 5 and 15 minute load averages.
  def self.load : Load
    {% if flag?(:freebsd) %}
      one, five, fifteen = Sysctl.loadavg
      Load.new(one, five, fifteen)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The number of CPUs (`hw.ncpu`).
  def self.ncpu : Int32
    {% if flag?(:freebsd) %}
      Sysctl.get_i64("hw.ncpu").to_i32
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # When the system booted (`kern.boottime`).
  def self.boot_time : Time
    {% if flag?(:freebsd) %}
      Sysctl.time("kern.boottime")
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The time since boot (`CLOCK_UPTIME`, as uptime(1) reads it): it does
  # not jump when the wall clock is set.
  def self.uptime : Time::Span
    {% if flag?(:freebsd) %}
      if LibC.clock_gettime(CLOCK_UPTIME, out spec) != 0
        errno = Errno.value
        raise SystemError.new("uptime", "clock_gettime(CLOCK_UPTIME): #{errno.message}", errno)
      end
      Time::Span.new(seconds: spec.tv_sec.to_i64, nanoseconds: spec.tv_nsec.to_i32)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Swap in bytes, summed over the swap devices (`vm.swap_info.N`, the
  # source of swapinfo(8)): `{total, used}`, `{0, 0}` without swap.
  def self.swap : {UInt64, UInt64}
    {% if flag?(:freebsd) %}
      page = Sysctl.get_u64("vm.stats.vm.v_page_size")
      base = Sysctl.mib("vm.swap_info")
      total = used = 0_u64
      index = 0
      loop do
        bytes = begin
          Sysctl.read(base + [index], "vm.swap_info.#{index}")
        rescue Sysctl::NotFoundError
          break
        end
        # struct xswdev: u_int version, dev_t dev (8), int flags, int nblks,
        # int used; sizes in pages.
        raise SystemError.new("swap", "vm.swap_info.#{index}: short value (#{bytes.size} bytes)") if bytes.size < 28
        format = IO::ByteFormat::SystemEndian
        total += format.decode(Int32, bytes[20, 4]).to_u64 * page
        used += format.decode(Int32, bytes[24, 4]).to_u64 * page
        index += 1
      end
      {total, used}
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
