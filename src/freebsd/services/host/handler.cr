require "./api"

module FreeBSD::Services::Host
  # Answers `Api` from the in-process `FreeBSD::Host` code.
  #
  # Nothing is allowed by default: *groups* names the metric groups that
  # may be read, *pids* and *uids* name the processes `process_usage` may
  # describe (a process is allowed when its pid is listed or its real or
  # effective uid is). A denied command raises `Api::Denied` and reads
  # nothing from the kernel.
  #
  # ```
  # server = FreeBSD::Services::Host::Server.new(
  #   groups: [Group::Memory, Group::Load], uids: [1001])
  # ```
  class Server < Api::Handler
    getter groups : Set(Group)
    getter pids : Set(Int32)
    getter uids : Set(UInt32)

    def initialize(groups : Enumerable(Group) = [] of Group,
                   pids : Enumerable(Int) = [] of Int32,
                   uids : Enumerable(Int) = [] of Int32)
      @groups = groups.to_set
      @pids = pids.map(&.to_i32).to_set
      @uids = uids.map(&.to_u32).to_set
      @sampler = ::FreeBSD::Host::ProcessSampler.new
    end

    def memory : ::FreeBSD::Host::Memory
      guard("memory", Group::Memory) { ::FreeBSD::Host.memory }
    end

    def swap : SwapInfo
      guard("swap", Group::Memory) do
        total, used = ::FreeBSD::Host.swap
        SwapInfo.new(total, used)
      end
    end

    def swap_devices : Items(::FreeBSD::Host::SwapDevice)
      guard("swap_devices", Group::Memory) { Items.new(::FreeBSD::Host.swap_devices) }
    end

    def cpu_times : ::FreeBSD::Host::CpuTimes
      guard("cpu_times", Group::Cpu) { ::FreeBSD::Host.cpu_times }
    end

    def cpu_times_each : Items(::FreeBSD::Host::CpuTimes)
      guard("cpu_times_each", Group::Cpu) { Items.new(::FreeBSD::Host.cpu_times_each) }
    end

    def ncpu : Int32
      guard("ncpu", Group::Cpu) { ::FreeBSD::Host.ncpu }
    end

    def load : LoadAverage
      guard("load", Group::Load) { LoadAverage.from(::FreeBSD::Host.load) }
    end

    def uptime : UInt64
      guard("uptime", Group::Clock) { Math.max(::FreeBSD::Host.uptime.total_nanoseconds, 0.0).to_u64 }
    end

    def boot_time : Timestamp
      guard("boot_time", Group::Clock) { Timestamp.from(::FreeBSD::Host.boot_time) }
    end

    def disks(passthrough : Bool) : Items(DiskCounters)
      guard("disks", Group::Disks) do
        Items.new(::FreeBSD::Host.disk_counters(passthrough).map { |counters| DiskCounters.from(counters) })
      end
    end

    def memory_zones : Items(::FreeBSD::Host::MemZone)
      guard("memory_zones", Group::KernelMemory) { Items.new(::FreeBSD::Host.memory_zones) }
    end

    def process_usage(pid : Int32) : ProcessInfo
      raise Api::Denied.new(command: "process_usage") if @pids.empty? && @uids.empty?
      process = failing("process_usage") { ::FreeBSD::Procstat.process?(pid) }
      # An unlisted pid is denied whether or not it exists, so the answer
      # does not tell a client which pids are alive.
      unless @pids.includes?(pid) || (process && (@uids.includes?(process.ruid) || @uids.includes?(process.uid)))
        raise Api::Denied.new(command: "process_usage")
      end
      raise Api::NoSuchProcess.new(pid: pid) unless process
      usage = failing("process_usage") { @sampler.sample(pid) }
      raise Api::NoSuchProcess.new(pid: pid) unless usage
      ProcessInfo.from(usage)
    end

    private def guard(command : String, group : Group, & : -> T) : T forall T
      raise Api::Denied.new(command: command) unless @groups.includes?(group)
      failing(command) { yield }
    end

    # Kernel failures become the declared `Unavailable`; the detail stays in
    # this process (it is logged to STDERR), the client only learns the command.
    private def failing(command : String, & : -> T) : T forall T
      yield
    rescue ex : ::FreeBSD::Host::Error | ::FreeBSD::Sysctl::Error | ::FreeBSD::Procstat::Error
      STDERR.puts "services/host: #{command}: #{ex.message}"
      raise Api::Unavailable.new(command: command)
    end
  end
end
