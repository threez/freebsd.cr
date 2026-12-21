# FreeBSD::Host

Host and process statistics like [top(1)], [vmstat(8)], [uptime(1)] and
[ps(1)], read from the kernel through `FreeBSD::Sysctl` and
`FreeBSD::Procstat` instead of running those tools: memory and swap, CPU
usage (total and per CPU), load averages, uptime, per-process `%cpu`
and RSS, per-disk I/O rates, kernel memory zones and swap devices.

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

## Disks

`Host.disks` returns a `DiskSampler` over the devstat(9) counters
(libdevstat(3), what iostat(8) shows). It is primed when created; each
`sample` returns one `DiskUsage` per device with the rates since the
previous call:

```crystal
disks = FreeBSD::Host.disks          # passthrough: false leaves out pass0, ...
sleep 1.second
disks.sample.each do |disk|
  disk.device                        # => "ada0"
  disk.read_bytes_per_sec            # iostat kr/s * 1024 (also write_, free_)
  disk.reads_per_sec                 # r/s (also writes_, frees_, others_)
  disk.ops_per_sec                   # tps
  disk.busy_percent                  # %b, 0 to 100
  disk.read_latency_ms               # ms/r (also write_, free_, other_)
  disk.latency_ms                    # ms/t, all operations
  disk.queue_length                  # qlen
end
```

`Host.disk_counters` returns the cumulative `DiskCounters` (bytes and
operations per kind, summed durations, `busy_seconds`, `interface`,
`passthrough?`) since each device was created. "Free" is `BIO_DELETE`
(TRIM), "other" is flush and other no-data operations. A device that
appears between samples counts from zero; a counter that goes backwards
counts as no activity. Intervals of a few milliseconds are coarse.

## Kernel memory zones

```crystal
zone = FreeBSD::Host.memory_zone?("mbuf")      # a row of vmstat -z
zone.size; zone.limit; zone.used; zone.free
zone.requests; zone.failures; zone.sleeps; zone.xdomain
zone.total_bytes                               # (used + free) * size
FreeBSD::Host.memory_zones.max_by(&.total_bytes)   # the biggest zone
```

Read with `memstat_sysctl_uma`; kernel order, no privileges needed. For
rates, keep two readings and subtract `requests` and `failures`.

## Swap

`Host.memory` and `Host.swap` give the total; `Host.swap_devices` lists
the devices as swapinfo(8) does (kvm_getswapinfo(3)):

```crystal
FreeBSD::Host.swap_devices   # => [SwapDevice(name: "/dev/ada0p3", total: ..., used: ...)]
device.free; device.used_percent
```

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

- devstat lists `pass*` nodes next to the disks they front, as iostat does;
  filter them with `passthrough: false` before summing over disks.
- `busy_percent` uses devstat's `busy_time`, which the kernel only adds
  when the device goes idle, so a device busy for the whole interval can
  read slightly low and the figure is capped at 100.
- libmemstat can spin forever on some hosts. In the jail this was
  developed in, `memstat_sysctl_uma` (and `vmstat -z`) never returned
  although a plain `sysctl vm.zone_stats` works; there is no timeout
  around the call. The live specs skip when `vmstat -z` does not finish
  in 10 seconds.
- `swap_devices` is empty without swap; names get a `/dev/` prefix.

## Errors

| Error | When |
|---|---|
| `SystemError` | the kernel returned a misshapen value, or libdevstat / libmemstat / libkvm failed |
| `UnsupportedPlatformError` | not FreeBSD |

Sysctl failures raise `FreeBSD::Sysctl::Error` subclasses.

[top(1)]: https://man.freebsd.org/cgi/man.cgi?query=top&sektion=1
[vmstat(8)]: https://man.freebsd.org/cgi/man.cgi?query=vmstat&sektion=8
[uptime(1)]: https://man.freebsd.org/cgi/man.cgi?query=uptime&sektion=1
[ps(1)]: https://man.freebsd.org/cgi/man.cgi?query=ps&sektion=1

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
