# Entry point for host and process statistics: memory, CPU load, load
# averages, uptime and per-process CPU and resident memory, what top(1),
# vmstat(8), uptime(1) and ps(1) show, without running them.
#
# Provides:
# - `FreeBSD::Host.memory` — physical memory and swap (`Memory`)
# - `FreeBSD::Host.cpu` — a `CpuSampler`: percent per state since its
#   previous call, in total and per CPU; `.cpu_times` for the raw counters
# - `FreeBSD::Host.load` / `.uptime` / `.boot_time` / `.ncpu`
# - `FreeBSD::Host::ProcessSampler` — `%cpu` and RSS of processes, over
#   the interval between two samples (`require "freebsd/host/process"`: it
#   needs procstat, which `freebsd/host` alone does not load)
# - `FreeBSD::Host.disks` — a `DiskSampler`: per-disk bytes/s, ops/s, busy
#   percent and latency between two calls (libdevstat, iostat -x);
#   `.disk_counters` for the raw counters
# - `FreeBSD::Host.memory_zones` — the kernel's UMA zones (libmemstat,
#   vmstat -z); `.swap_devices` — swap per device (swapinfo)
#
# ```
# require "freebsd/host"
#
# mem = FreeBSD::Host.memory
# puts "#{mem.used // 1_048_576} of #{mem.total // 1_048_576} MiB used"
#
# cpu = FreeBSD::Host.cpu
# sleep 1.second
# puts "#{cpu.sample.total.busy.round(1)}% busy"
#
# FreeBSD::Host.load   # => Load(one: 0.5, five: 0.8, fifteen: 0.6)
# FreeBSD::Host.uptime # => 6:15:00
# ```
#
# Everything works without privileges, also in jails (a jail sees the
# host's figures; see the README for the quirks).
module FreeBSD::Host
  # True when running on a platform with these sysctls (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./sysctl"
require "./host/errors"
require "./host/api"
require "./host/cpu"
require "./host/disk"
require "./host/memzone"
