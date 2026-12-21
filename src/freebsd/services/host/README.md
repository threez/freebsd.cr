# FreeBSD::Services::Host

Read-only host statistics as a privsep service: memory, swap, CPU counters,
load, uptime, disk counters, kernel memory zones and per-process usage over a
narrow, typed nvlist API. It wraps [`FreeBSD::Host`](../../host/README.md);
nothing is reimplemented. The client gets figures, never a way to read other
sysctls or kernel memory.

```crystal
require "freebsd/services/host"

alias H = FreeBSD::Services::Host
```

## Commands

`H::Api` is declared with `Privsep.service`; `H::Api::Client` is the typed
client and `H::Server` the handler.

| Command | Returns | Group |
| --- | --- | --- |
| `memory` | `FreeBSD::Host::Memory` | `Memory` |
| `swap` | `SwapInfo(total, used)` | `Memory` |
| `swap_devices` | `Array(FreeBSD::Host::SwapDevice)` | `Memory` |
| `cpu_times` | `FreeBSD::Host::CpuTimes` (all CPUs summed) | `Cpu` |
| `cpu_times_each` | `Array(FreeBSD::Host::CpuTimes)` | `Cpu` |
| `ncpu` | `Int32` | `Cpu` |
| `load` | `FreeBSD::Host::Load` | `Load` |
| `uptime` | `UInt64` nanoseconds | `Clock` |
| `boot_time` | `Time` | `Clock` |
| `disks(passthrough)` | `Array(FreeBSD::Host::DiskCounters)` | `Disks` |
| `memory_zones` | `Array(FreeBSD::Host::MemZone)` | `KernelMemory` |
| `process_usage(pid)` | `ProcessInfo` (`#to_host` gives `Host::ProcessUsage`) | pid/uid allow-list |

Errors (declared, so a client sees the class, never a message): `Denied
(command)`, `NoSuchProcess (pid)`, `Unavailable (command)` (the kernel
interface failed; the detail goes to the service's STDERR).

The `FreeBSD::Host` records `Memory`, `CpuTimes`, `MemZone`, `SwapDevice`,
`Load` and `DiskCounters` cross the wire as they are (`api.cr` reopens them to
`include Privsep::Fields`: integers, strings and `Float64`). Lists are
`Array(T)` and `boot_time` is a `Time`, so
`DiskUsage.between(a, b, seconds)` works on the client with what it got. Only
`ProcessInfo` is a twin of `Host::ProcessUsage` (its run time is a
`Time::Span`, which the codec does not carry: `runtime_ns`, `#to_host`).

## Limits (default: deny everything)

```crystal
server = H::Server.new(
  groups: [H::Group::Memory, H::Group::Load, H::Group::Clock],
  pids: [1234],      # process_usage for these pids ...
  uids: [1001])      # ... and for processes of these uids (real or effective)
```

An empty `Server.new` answers nothing. A denied command raises `Api::Denied`
and reads nothing from the kernel. `process_usage` for a pid that is not
allowed is `Denied` whether or not the process exists, so the answer does not
reveal which pids are alive; an allowed pid that is gone is `NoSuchProcess`.

## Starting it

As a process of a `Sandbox.define` graph, or on its own over an edge
(`Privsep::Edge.new(socket, peer:, local:, dispatcher: H::Server.new(...))`,
see the privsep README, "Lower level"). `Denied` and `NoSuchProcess` are
`benign: true` errors: they do not spend the edge's `error_budget` /
`error_rate`, but the rate and in-flight limits still apply to every call, so
set `rate:` in the `Limits` of a service that faces less trusted peers.

```crystal
# as a graph process (unprivileged, no cap_enter, nothing to drop here)
process :host do
  sandbox false
  serves H::Api, with: H::Server, args: {groups: [H::Group::Memory, H::Group::Load]}
end

# or as a standalone daemon on a Unix socket
H::Api # the generated client: H::Api::Client.connect(path, server_uid: ...)
FreeBSD::Privsep::Daemon.run(H::Api, -> { H::Server.new(groups: [H::Group::Load]) },
  socket: "/var/run/host/host.sock", allow_uids: [1001])
```

`spec/services/host_launch_spec.cr` builds a fixture that starts the service
both ways.

## Confinement: no `cap_enter`, run unprivileged and chrooted

Probed with `in_sandbox_child` after `Capsicum.sandbox!`
(`spec/services/host_spec.cr`, "works in capability mode only for ..."):

| In capability mode | Result |
| --- | --- |
| `ncpu` (`hw.ncpu` carries `CTLFLAG_CAPRD`), `uptime` (`clock_gettime`) | work |
| `memory`, `swap`, `swap_devices` (`vm.stats.vm.*`, `vm.swap_info.N`) | `sysctl(2)`: "Not permitted in capability mode" |
| `cpu_times*` (`kern.cp_times`), `load` (`vm.loadavg`), `boot_time` (`kern.boottime`) | same |
| `disks` (libdevstat, `kern.devstat.*`) | `devstat_getdevs` fails |
| `memory_zones` (libmemstat, `vm.zone_stats`) | `memstat_sysctl_uma: Version mismatch` (the EPERM) |
| `process_usage` (libprocstat, `kern.proc.pid.N` by MIB) | `sysctl(2)` refused |

So the whole service cannot run in capability mode, and the sysctl Casper
service does not close the gap: it reads scalars by name
(`kern.cp_times`, `vm.loadavg`, `kern.boottime`, `vm.stats.vm.v_page_size`
and `kern.devstat.all` worked in a probe), but not the MIB-indexed ones
(`vm.swap_info.0`, `kern.proc.pid.N` are `ENOENT` by name), and libdevstat,
libmemstat and libprocstat call `sysctl(2)` themselves, so their calls cannot
be redirected without reimplementing the libraries.

The service therefore runs **without `cap_enter`**, as an unprivileged
user (`nobody`) in an empty chroot (`/var/empty`): none of the figures need
root, a descriptor, a path or the network (`kern.proc` shows processes the
user may see; see `security.bsd.see_other_uids`). Keep `Privsep.harden!`
(no ptrace, no core) on. The code that parses nothing from the client
except a `pid` and a `Bool` is the only reachable surface.
In a graph this is `process :host do sandbox false ... end` (it keeps the
uid it was started with; add `user "nobody", chroot: "/var/empty"` when
started as root).

## Specs

`spec/services/host_spec.cr`: every command over an in-process edge pair,
deny-by-default, group and pid/uid allow-lists, `NoSuchProcess`, the codec
round trip of empty lists and floats, and the capability-mode probe above.
`memory_zones` is skipped on hosts where `vmstat -z` does not finish (some
jails make libmemstat spin).

## Security

Threats, controls and residual risks: [THREAT.md](THREAT.md).
