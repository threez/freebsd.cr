# FreeBSD::Host

Host and process statistics like [top(1)], [vmstat(8)], [uptime(1)] and
[ps(1)], read from the kernel through `FreeBSD::Sysctl` and
`FreeBSD::Procstat` instead of running those tools: memory and swap, CPU
usage (total and per CPU), load averages, uptime, and per-process `%cpu`
and RSS.

```crystal
require "freebsd/host"
```

> **Platform:** FreeBSD only; elsewhere every call raises
> `FreeBSD::Host::UnsupportedPlatformError`. No privileges needed, also in
> jails.

## Memory

```crystal
mem = FreeBSD::Host.memory
mem.total          # hw.physmem, bytes
mem.free           # vm.stats.vm.v_free_count * page size
mem.active
mem.inactive
mem.laundry
mem.wired          # includes the ZFS ARC
mem.available      # free + inactive
mem.used           # total - available
mem.used_percent   # => 41.2
mem.swap_total     # summed over vm.swap_info.N (0 without swap)
mem.swap_used
mem.swap_free
```

## CPU

`Host.cpu` returns a sampler primed at creation; each `sample` reports the
share of time per state since the previous call, 0 to 100:

```crystal
cpu = FreeBSD::Host.cpu
sleep 1.second
sample = cpu.sample
sample.total.busy       # => 12.5 (user + nice + system + interrupt)
sample.total.idle       # => 87.5
sample.cpus[0].user     # per CPU, from kern.cp_times
sample.cpus.size        # one entry per CPU
```

The raw cumulative counters (ticks at `stathz`) are `Host.cpu_times` (summed)
and `Host.cpu_times_each`. A counter that goes backwards counts as no time,
and an interval without ticks reads all zeros.

## Load, uptime, CPUs

```crystal
FreeBSD::Host.load        # => Load(one: 0.56, five: 0.84, fifteen: 0.63)
FreeBSD::Host.uptime      # => 6:15:00 (CLOCK_UPTIME)
FreeBSD::Host.boot_time   # => Time (kern.boottime)
FreeBSD::Host.ncpu        # => 8
```

## Processes

`ProcessSampler` reads `kern.proc` (via `FreeBSD::Procstat`) and returns a
`ProcessUsage` per process:

```crystal
sampler = FreeBSD::Host::ProcessSampler.new
sampler.sample(pid)              # first sample: lifetime average
sleep 1.second
usage = sampler.sample(pid)      # nil when the process is gone
usage.cpu_percent                # CPU time / wall time since the last sample
usage.raw_cpu_percent            # the kernel's decayed %cpu (ps -C)
usage.resident_size              # bytes (ps rss)
usage.virtual_size               # bytes (ps vsz)
usage.runtime                    # CPU time (ps time)
sampler.sample([pid1, pid2])     # several, skipping the ones that are gone
sampler.sample_all               # every process, forgetting the ones gone
sampler.forget(pid)
```

`cpu_percent` tracks current load (100 is one full CPU, multithreaded
processes can exceed it); ps's `%cpu` is a decayed average that lags. A
process that is reused under the same pid (different start time) restarts
the measurement.

## Quirks

- `kern.cp_time` reads all zeros inside some jails while `kern.cp_times` is
  filled in, so the sampler uses `kern.cp_times` only and sums it for the
  total. The per-CPU array can be longer than `hw.ncpu` (`mp_maxid + 1`).
- CPU counters tick at `stathz` (typically 127 Hz): intervals under a few
  hundred milliseconds are coarse.
- A jail sees the host's memory, CPU and load figures, and some of the
  `vm.stats.vm` counters (inactive, wired) can read 0 in restricted
  environments.
- `Memory#wired` includes the ZFS ARC, so `used` on a ZFS host counts the
  cache as in use (use `kstat.zfs.misc.arcstats.size` to subtract it).
- `raw_cpu_percent` is `ki_pctcpu` as `ps -C` prints it. Plain `ps` divides
  it by `1 - exp(swtime * log(ccpu))` to correct young processes, so the
  two differ for processes that have run a short time. A forked child
  inherits its parent's value; like ps, `raw_cpu_percent` reads 0 until
  `ki_swtime` is above 0 (about a second).
- Process sizes come from the kernel's page counts times `hw.pagesize`.

## Errors

| Error | When |
|---|---|
| `SystemError` | the kernel returned a misshapen value |
| `UnsupportedPlatformError` | not FreeBSD |

Sysctl failures raise `FreeBSD::Sysctl::Error` subclasses.

[top(1)]: https://man.freebsd.org/cgi/man.cgi?query=top&sektion=1
[vmstat(8)]: https://man.freebsd.org/cgi/man.cgi?query=vmstat&sektion=8
[uptime(1)]: https://man.freebsd.org/cgi/man.cgi?query=uptime&sektion=1
[ps(1)]: https://man.freebsd.org/cgi/man.cgi?query=ps&sektion=1
