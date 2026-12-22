require "./lib_stat"
require "./swap"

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
end
