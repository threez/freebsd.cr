require "../../privsep"
require "../../host"

# Records of `FreeBSD::Host` that cross the wire as they are: integers,
# strings and floats only.
{% for name in %w[Memory CpuTimes MemZone SwapDevice Load DiskCounters] %}
  struct ::FreeBSD::Host::{{ name.id }}
    include ::FreeBSD::Privsep::Fields
  end
{% end %}

module FreeBSD::Services::Host
  # `Host.swap`: bytes summed over the swap devices.
  record SwapInfo, total : UInt64, used : UInt64 do
    include ::FreeBSD::Privsep::Fields
  end

  # `Host::ProcessSampler#sample` for one process (`ProcessUsage` with the
  # run time as nanoseconds).
  record ProcessInfo,
    pid : Int32,
    command : String,
    cpu_percent : Float64,
    raw_cpu_percent : Float64,
    resident_size : UInt64,
    virtual_size : UInt64,
    runtime_ns : UInt64,
    threads : Int32 do
    include ::FreeBSD::Privsep::Fields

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

  # Read-only host statistics. Every command is denied unless the `Server`
  # was created with its group (or, for `process_usage`, the pid or uid).
  # Lists are `Array`s and times are `Time`; `uptime` is nanoseconds.
  FreeBSD::Privsep.service Api do
    rpc memory, returns: ::FreeBSD::Host::Memory
    rpc swap, returns: SwapInfo
    rpc swap_devices, returns: Array(::FreeBSD::Host::SwapDevice)
    rpc cpu_times, returns: ::FreeBSD::Host::CpuTimes
    rpc cpu_times_each, returns: Array(::FreeBSD::Host::CpuTimes)
    rpc ncpu, returns: Int32
    rpc load, returns: ::FreeBSD::Host::Load
    rpc uptime, returns: UInt64
    rpc boot_time, returns: Time
    rpc disks(passthrough : Bool), returns: Array(::FreeBSD::Host::DiskCounters)
    rpc memory_zones, returns: Array(::FreeBSD::Host::MemZone)
    rpc process_usage(pid : Int32), returns: ProcessInfo
    # The command's group (or the pid/uid allow-list) is not allowed.
    # An expected refusal: it does not spend the peer's error budget.
    error Denied, command : String, benign: true
    error NoSuchProcess, pid : Int32, benign: true
    # The kernel interface failed (the figure is not available here).
    error Unavailable, command : String
  end
end
