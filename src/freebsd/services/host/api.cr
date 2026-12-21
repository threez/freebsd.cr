require "../../privsep"
require "../../nvlist"
require "../../host"

module FreeBSD::Services::Host
  # The host records that cross the wire unchanged (integers and strings
  # only). Opened here so they encode and decode as nvlists.
  struct ::FreeBSD::Host::Memory
    include ::FreeBSD::NVList::Serializable
  end

  struct ::FreeBSD::Host::CpuTimes
    include ::FreeBSD::NVList::Serializable
  end

  struct ::FreeBSD::Host::MemZone
    include ::FreeBSD::NVList::Serializable
  end

  struct ::FreeBSD::Host::SwapDevice
    include ::FreeBSD::NVList::Serializable
  end

  # Converter for a list field: libnv has no empty arrays, so the list
  # travels as `{n: count, items: [...]}` with `items` left out when empty.
  # The decoder checks `n` against the array, so a lying peer is a bad payload.
  module List(T)
    def self.to_nvlist(items : Array(T), builder : ::FreeBSD::NVList::Builder, key : String) : Nil
      builder.nvlist(key) do |child|
        child.number("n", items.size.to_u64)
        child.nvlist_array("items", items) { |item_builder, item| item.to_nvlist_fields(item_builder) } unless items.empty?
      end
    end

    def self.from_nvlist(pull : ::FreeBSD::NVList::PullParser, key : String) : Array(T)
      inner = pull.read_nvlist(key)
      count = inner.read_number("n")
      return [] of T if count == 0
      parsers = inner.read_nvlist_array("items")
      raise ArgumentError.new("list #{key}: count #{count} does not match #{parsers.size} items") unless parsers.size.to_u64 == count
      parsers.map { |item| T.new(item) }
    end
  end

  # A `Float64` carried as its IEEE bits (the wire has integers only).
  module F64
    def self.to_nvlist(value : Float64, builder : ::FreeBSD::NVList::Builder, key : String) : Nil
      builder.number(key, value.unsafe_as(UInt64))
    end

    def self.from_nvlist(pull : ::FreeBSD::NVList::PullParser, key : String) : Float64
      pull.read_number(key).unsafe_as(Float64)
    end
  end

  # `Host.swap`: bytes summed over the swap devices.
  record SwapInfo, total : UInt64, used : UInt64 do
    include ::FreeBSD::NVList::Serializable
  end

  # `Host.load`.
  struct LoadAverage
    include ::FreeBSD::NVList::Serializable

    @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::Host::F64)]
    getter one : Float64
    @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::Host::F64)]
    getter five : Float64
    @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::Host::F64)]
    getter fifteen : Float64

    def initialize(@one : Float64, @five : Float64, @fifteen : Float64)
    end

    def self.from(load : ::FreeBSD::Host::Load) : LoadAverage
      new(load.one, load.five, load.fifteen)
    end

    def to_host : ::FreeBSD::Host::Load
      ::FreeBSD::Host::Load.new(one, five, fifteen)
    end
  end

  # A point in time (`Host.boot_time`).
  record Timestamp, seconds : UInt64, nanoseconds : UInt32 do
    include ::FreeBSD::NVList::Serializable

    def self.from(time : Time) : Timestamp
      new(Math.max(time.to_unix, 0_i64).to_u64, time.nanosecond.to_u32)
    end

    def to_time : Time
      Time.unix(seconds.to_i64) + nanoseconds.to_i32.nanoseconds
    end
  end

  # `Host.disk_counters` for one device; durations in nanoseconds.
  record DiskCounters,
    name : String,
    unit : UInt32,
    block_size : UInt32,
    type_flags : UInt32,
    bytes_read : UInt64,
    bytes_written : UInt64,
    bytes_freed : UInt64,
    reads : UInt64,
    writes : UInt64,
    frees : UInt64,
    others : UInt64,
    read_ns : UInt64,
    write_ns : UInt64,
    free_ns : UInt64,
    other_ns : UInt64,
    busy_ns : UInt64,
    queue_length : UInt32 do
    include ::FreeBSD::NVList::Serializable

    def self.from(counters : ::FreeBSD::Host::DiskCounters) : DiskCounters
      ns = ->(seconds : Float64) { (Math.max(seconds, 0.0) * 1_000_000_000).to_u64 }
      new(counters.name, counters.unit.to_u32!, counters.block_size, counters.type_flags.to_u32!,
        counters.bytes_read, counters.bytes_written, counters.bytes_freed,
        counters.reads, counters.writes, counters.frees, counters.others,
        ns.call(counters.read_seconds), ns.call(counters.write_seconds),
        ns.call(counters.free_seconds), ns.call(counters.other_seconds),
        ns.call(counters.busy_seconds), Math.max(counters.queue_length, 0).to_u32)
    end

    # The record `FreeBSD::Host::DiskSampler` and `DiskUsage.between` work on.
    def to_host : ::FreeBSD::Host::DiskCounters
      sec = ->(nanoseconds : UInt64) { nanoseconds / 1_000_000_000.0 }
      ::FreeBSD::Host::DiskCounters.new(name, unit.to_i32, block_size, type_flags.to_i32,
        bytes_read, bytes_written, bytes_freed, reads, writes, frees, others,
        sec.call(read_ns), sec.call(write_ns), sec.call(free_ns), sec.call(other_ns),
        sec.call(busy_ns), queue_length.to_i32)
    end
  end

  # `Host::ProcessSampler#sample` for one process.
  struct ProcessInfo
    include ::FreeBSD::NVList::Serializable

    getter pid : Int32
    getter command : String
    @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::Host::F64)]
    getter cpu_percent : Float64
    @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::Host::F64)]
    getter raw_cpu_percent : Float64
    getter resident_size : UInt64
    getter virtual_size : UInt64
    getter runtime_ns : UInt64
    getter threads : Int32

    def initialize(@pid : Int32, @command : String, @cpu_percent : Float64, @raw_cpu_percent : Float64,
                   @resident_size : UInt64, @virtual_size : UInt64, @runtime_ns : UInt64, @threads : Int32)
    end

    def self.from(usage : ::FreeBSD::Host::ProcessUsage) : ProcessInfo
      new(usage.pid, usage.command, usage.cpu_percent, usage.raw_cpu_percent,
        usage.resident_size, usage.virtual_size,
        Math.max(usage.runtime.total_nanoseconds, 0.0).to_u64, usage.threads)
    end

    def to_host : ::FreeBSD::Host::ProcessUsage
      ::FreeBSD::Host::ProcessUsage.new(pid, command, cpu_percent, raw_cpu_percent,
        resident_size, virtual_size, Time::Span.new(nanoseconds: runtime_ns.to_i64), threads)
    end
  end

  # A list result (`cpu_times_each`, `disks`, `memory_zones`, `swap_devices`).
  struct Items(T)
    include ::FreeBSD::NVList::Serializable

    @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::Host::List(T))]
    getter items : Array(T)

    def initialize(@items : Array(T))
    end
  end

  # The metric groups a `Server` can be allowed to answer.
  enum Group
    # `memory`, `swap`, `swap_devices`
    Memory
    # `cpu_times`, `cpu_times_each`, `ncpu`
    Cpu
    # `load`
    Load
    # `uptime`, `boot_time`
    Clock
    # `disks`
    Disks
    # `memory_zones` (kernel allocator internals)
    KernelMemory
  end
end

# Read-only host statistics. Every command is denied unless the `Server`
# was created with its group (or, for `process_usage`, the pid or uid).
::FreeBSD::Privsep.service FreeBSD::Services::Host::Api do
  rpc memory, returns: ::FreeBSD::Host::Memory
  rpc swap, returns: ::FreeBSD::Services::Host::SwapInfo
  rpc swap_devices, returns: ::FreeBSD::Services::Host::Items(::FreeBSD::Host::SwapDevice)
  rpc cpu_times, returns: ::FreeBSD::Host::CpuTimes
  rpc cpu_times_each, returns: ::FreeBSD::Services::Host::Items(::FreeBSD::Host::CpuTimes)
  rpc ncpu, returns: Int32
  rpc load, returns: ::FreeBSD::Services::Host::LoadAverage
  rpc uptime, returns: UInt64
  rpc boot_time, returns: ::FreeBSD::Services::Host::Timestamp
  rpc disks(passthrough : Bool), returns: ::FreeBSD::Services::Host::Items(::FreeBSD::Services::Host::DiskCounters)
  rpc memory_zones, returns: ::FreeBSD::Services::Host::Items(::FreeBSD::Host::MemZone)
  rpc process_usage(pid : Int32), returns: ::FreeBSD::Services::Host::ProcessInfo
  # The command's group (or the pid/uid allow-list) is not allowed.
  error Denied, command : String
  error NoSuchProcess, pid : Int32
  # The kernel interface failed (the figure is not available here).
  error Unavailable, command : String
end
