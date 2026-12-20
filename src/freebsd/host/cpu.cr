module FreeBSD::Host
  # Cumulative CPU time in clock ticks (`stathz`) per state, as
  # `kern.cp_time` counts it.
  record CpuTimes,
    user : Int64,
    nice : Int64,
    system : Int64,
    interrupt : Int64,
    idle : Int64 do
    def total : Int64
      user + nice + system + interrupt + idle
    end

    # Everything but idle.
    def busy : Int64
      total - idle
    end

    # :nodoc:
    def self.from(values : Array(Int64), offset : Int32 = 0) : CpuTimes
      new(values[offset], values[offset + 1], values[offset + 2], values[offset + 3], values[offset + 4])
    end

    # :nodoc:
    def self.zero : CpuTimes
      new(0_i64, 0_i64, 0_i64, 0_i64, 0_i64)
    end

    # :nodoc:
    def +(other : CpuTimes) : CpuTimes
      CpuTimes.new(user + other.user, nice + other.nice, system + other.system,
        interrupt + other.interrupt, idle + other.idle)
    end
  end

  # The share of time per state, 0 to 100, over an interval.
  record CpuUsage,
    user : Float64,
    nice : Float64,
    system : Float64,
    interrupt : Float64,
    idle : Float64 do
    # Everything but idle (what top's `100 - idle` shows).
    def busy : Float64
      user + nice + system + interrupt
    end

    # :nodoc:
    # The usage between two readings. A reading that went backwards (a
    # counter reset) counts as no time; no elapsed ticks gives all zeros.
    def self.between(before : CpuTimes, now : CpuTimes) : CpuUsage
      user = Math.max(now.user - before.user, 0_i64)
      nice = Math.max(now.nice - before.nice, 0_i64)
      system = Math.max(now.system - before.system, 0_i64)
      interrupt = Math.max(now.interrupt - before.interrupt, 0_i64)
      idle = Math.max(now.idle - before.idle, 0_i64)
      sum = user + nice + system + interrupt + idle
      return new(0.0, 0.0, 0.0, 0.0, 0.0) if sum.zero?
      scale = 100.0 / sum
      new(user * scale, nice * scale, system * scale, interrupt * scale, idle * scale)
    end
  end

  # One `CpuSampler#sample`: all CPUs together and each CPU.
  record CpuSample, total : CpuUsage, cpus : Array(CpuUsage)

  # The raw counters of all CPUs summed.
  def self.cpu_times : CpuTimes
    cpu_times_each.reduce { |sum, times| sum + times }
  end

  # The raw counters of each CPU (`kern.cp_times`).
  def self.cpu_times_each : Array(CpuTimes)
    {% if flag?(:freebsd) %}
      values = Sysctl.get("kern.cp_times")
      unless values.is_a?(Array(Int64)) && !values.empty? && values.size % 5 == 0
        raise SystemError.new("cpu", "kern.cp_times: unexpected value #{values.class}")
      end
      Array.new(values.size // 5) { |cpu| CpuTimes.from(values, cpu * 5) }
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # A CPU sampler, primed now: the first `CpuSampler#sample` covers the
  # time since this call.
  def self.cpu : CpuSampler
    CpuSampler.new
  end

  # Reports CPU usage in percent since its previous call, like top(1)'s
  # CPU line, in total and per CPU.
  #
  # ```
  # sampler = FreeBSD::Host.cpu
  # sleep 1.second
  # usage = sampler.sample
  # usage.total.busy   # => 12.5
  # usage.cpus[0].idle # => 87.0
  # ```
  #
  # It reads `kern.cp_times` only and sums for the total, so the figures
  # agree with each other (`kern.cp_time` reads all zeros in some jails).
  # Samples taken in quick succession are coarse: the counters tick at
  # `stathz`, typically 127 Hz.
  class CpuSampler
    @previous : Array(CpuTimes)

    def initialize
      @previous = Host.cpu_times_each
    end

    # The usage since the previous call (or since creation).
    def sample : CpuSample
      now = Host.cpu_times_each
      before = @previous
      @previous = now
      # A CPU that appeared since the last reading counts from zero.
      cpus = now.map_with_index do |times, cpu|
        CpuUsage.between(before[cpu]? || CpuTimes.zero, times)
      end
      sum_before = before.reduce(CpuTimes.zero) { |sum, times| sum + times }
      sum_now = now.reduce(CpuTimes.zero) { |sum, times| sum + times }
      CpuSample.new(CpuUsage.between(sum_before, sum_now), cpus)
    end
  end
end
