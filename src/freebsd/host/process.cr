require "../host"
require "../procstat"

module FreeBSD::Host
  # CPU and memory of one process at a sample (`ProcessSampler#sample`).
  record ProcessUsage,
    pid : Int32,
    command : String,
    # CPU time used divided by the elapsed time since the previous
    # sample of this process (since it started, for the first sample).
    # 100 is one full CPU; multithreaded processes can exceed it.
    cpu_percent : Float64,
    # The kernel's decayed `%cpu` (`ps -C`: the raw figure, without ps's
    # correction for young processes).
    raw_cpu_percent : Float64,
    # Resident set size in bytes (ps `rss`).
    resident_size : UInt64,
    # Virtual size in bytes (ps `vsz`).
    virtual_size : UInt64,
    # CPU time used in total (ps `time`).
    runtime : Time::Span,
    threads : Int32

  # Measures `%cpu` and RSS of processes from `kern.proc` (through
  # `Procstat`), the figures ps(1) prints, without running it.
  #
  # `cpu_percent` is the CPU time spent between two samples of the same
  # process divided by the wall time between them, which tracks current
  # load; the kernel's decayed average is `ProcessUsage#raw_cpu_percent`.
  #
  # ```
  # sampler = FreeBSD::Host::ProcessSampler.new
  # sampler.sample(pid)
  # sleep 1.second
  # sampler.sample(pid).try(&.cpu_percent) # => 41.7, nil if it exited
  # ```
  class ProcessSampler
    # Offset of ki_swtime in struct kinfo_proc (after ki_pctcpu at 308,
    # ki_estcpu and ki_slptime).
    private SWTIME = 320

    private record Seen, started_at : Time, runtime : Time::Span, at : Time::Instant

    def initialize
      @seen = {} of Int32 => Seen
    end

    # Samples `pid`; `nil` when there is no such process (it is also
    # forgotten). Needs no privileges for processes you may see
    # (`security.bsd.see_other_uids`).
    def sample(pid : Int) : ProcessUsage?
      process = Procstat.process?(pid)
      unless process
        @seen.delete(pid.to_i32)
        return
      end
      now = Time.instant
      runtime = process.runtime
      previous = @seen[process.pid]?
      percent = if previous && previous.started_at == process.started_at && now > previous.at
                  (runtime - previous.runtime).total_seconds * 100.0 / (now - previous.at).total_seconds
                else
                  age = (Time.utc - process.started_at).total_seconds
                  age > 0 ? runtime.total_seconds * 100.0 / age : 0.0
                end
      @seen[process.pid] = Seen.new(process.started_at, runtime, now)
      ProcessUsage.new(process.pid, process.command, Math.max(percent, 0.0), raw_percent(process),
        process.resident_size, process.virtual_size, runtime, process.thread_count)
    end

    # Samples each of `pids`, skipping the ones that are gone.
    def sample(pids : Enumerable(Int)) : Array(ProcessUsage)
      pids.compact_map { |pid| sample(pid) }
    end

    # Samples every process (`ps ax`) and forgets the ones that are gone.
    def sample_all : Array(ProcessUsage)
      processes = Procstat.processes
      alive = processes.map(&.pid).to_set
      @seen.select! { |pid, _| alive.includes?(pid) }
      processes.compact_map { |process| sample(process.pid) }
    end

    # `ps -C`: the kernel's decayed pctcpu, but 0 while `ki_swtime` is 0
    # (a fork copies its parent's pctcpu, which means nothing yet).
    private def raw_percent(process : Procstat::Process) : Float64
      process.record.u32(SWTIME).zero? ? 0.0 : process.cpu_percent
    end

    # Forgets `pid`, so its next sample starts afresh.
    def forget(pid : Int) : Nil
      @seen.delete(pid.to_i32)
    end
  end
end
