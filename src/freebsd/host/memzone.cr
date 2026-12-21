require "./lib_stat"

module FreeBSD::Host
  # One UMA zone of the kernel memory allocator, a row of `vmstat -z`
  # (`Host.memory_zones`).
  record MemZone,
    name : String,
    # Size of one item in bytes.
    size : UInt64,
    # Maximum number of items, 0 for no limit.
    limit : UInt64,
    # Items in use (vmstat `USED`).
    used : UInt64,
    # Items cached and free (vmstat `FREE`).
    free : UInt64,
    # Allocations since boot (vmstat `REQ`).
    requests : UInt64,
    # Allocations that failed (vmstat `FAIL`).
    failures : UInt64,
    # Allocations that had to sleep (vmstat `SLEEP`).
    sleeps : UInt64,
    # Allocations satisfied from another NUMA domain (vmstat `XDOMAIN`).
    xdomain : UInt64 do
    # Items held in total, used and free.
    def items : UInt64
      used + free
    end

    # Memory held by the zone in bytes (items times item size).
    def total_bytes : UInt64
      items * size
    end

    # Memory of the items in use.
    def used_bytes : UInt64
      used * size
    end

    # Memory of the cached free items.
    def free_bytes : UInt64
      free * size
    end
  end

  # The kernel's UMA zones in kernel order (as `vmstat -z` lists them),
  # read through libmemstat. `sort_by(&.total_bytes)` finds the big ones.
  #
  # Raises `SystemError` when libmemstat fails; it needs no privileges.
  def self.memory_zones : Array(MemZone)
    {% if flag?(:freebsd) %}
      list = LibHostStat.memstat_mtl_alloc
      raise SystemError.new("memory_zones", "memstat_mtl_alloc: out of memory", Errno::ENOMEM) if list.null?
      begin
        if LibHostStat.memstat_sysctl_uma(list, 0) < 0
          code = LibHostStat.memstat_mtl_geterror(list)
          message = String.new(LibHostStat.memstat_strerror(code))
          raise SystemError.new("memory_zones", "memstat_sysctl_uma: #{message}")
        end
        zones = [] of MemZone
        mtp = LibHostStat.memstat_mtl_first(list)
        until mtp.null?
          if LibHostStat.memstat_get_allocator(mtp) == LibHostStat::ALLOCATOR_UMA
            zones << MemZone.new(
              name: String.new(LibHostStat.memstat_get_name(mtp)),
              size: LibHostStat.memstat_get_size(mtp),
              limit: LibHostStat.memstat_get_countlimit(mtp),
              used: LibHostStat.memstat_get_count(mtp),
              free: LibHostStat.memstat_get_free(mtp),
              requests: LibHostStat.memstat_get_numallocs(mtp),
              failures: LibHostStat.memstat_get_failures(mtp),
              sleeps: LibHostStat.memstat_get_sleeps(mtp),
              xdomain: LibHostStat.memstat_get_xdomain(mtp))
          end
          mtp = LibHostStat.memstat_mtl_next(mtp)
        end
        zones
      ensure
        LibHostStat.memstat_mtl_free(list)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The UMA zone called `name` (`"mbuf"`, `"VNODE"`), or nil.
  def self.memory_zone?(name : String) : MemZone?
    memory_zones.find { |zone| zone.name == name }
  end

  # One swap device (a row of `swapinfo`).
  record SwapDevice,
    # The device path, `"/dev/ada0p3"`.
    name : String,
    # Bytes.
    total : UInt64,
    used : UInt64 do
    def free : UInt64
      total > used ? total - used : 0_u64
    end

    def used_percent : Float64
      total.zero? ? 0.0 : used * 100.0 / total
    end
  end

  # The swap devices, as `swapinfo(8)` lists them (`vm.swap_info.N`, the
  # source of `Host.swap`); empty without swap. `Host.swap` gives the sum.
  #
  # (kvm_getswapinfo(3) reports the same devices, but its total is a few
  # pages lower than the kernel's own `nblks`, so swapinfo's numbers differ.)
  def self.swap_devices : Array(SwapDevice)
    {% if flag?(:freebsd) %}
      page = Sysctl.get_u64("vm.stats.vm.v_page_size")
      base = Sysctl.mib("vm.swap_info")
      devices = [] of SwapDevice
      index = 0
      format = IO::ByteFormat::SystemEndian
      loop do
        bytes = begin
          Sysctl.read(base + [index], "vm.swap_info.#{index}")
        rescue Sysctl::NotFoundError
          break
        end
        # struct xswdev: u_int version, dev_t dev (8, at 8), int flags,
        # int nblks, int used; sizes in pages.
        raise SystemError.new("swap_devices", "vm.swap_info.#{index}: short value (#{bytes.size} bytes)") if bytes.size < 28
        dev = format.decode(UInt64, bytes[8, 8])
        name = String.new(LibHostStat.devname_r(dev, 0x2000_u32, Pointer(LibC::Char).malloc(256), 256) || "#NODEV".to_unsafe)
        name = "/dev/#{name}" unless name.starts_with?("/") || name.starts_with?('#')
        devices << SwapDevice.new(name, format.decode(Int32, bytes[20, 4]).to_u64 * page, format.decode(Int32, bytes[24, 4]).to_u64 * page)
        index += 1
      end
      devices
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
