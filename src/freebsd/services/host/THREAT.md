# services/host: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md). The wrapped code has its own notes in [host/THREAT.md](../../host/THREAT.md) and [procstat/THREAT.md](../../procstat/THREAT.md).

## Threat

The client of the service is a less trusted process (a web frontend, a plugin, a container agent) that should see some host figures and nothing else. The service must not become a way to read arbitrary sysctls, kernel memory or other users' processes, to learn which pids exist, or to crash or stall the host process.

## Controls

- Default deny: `Server.new` with no arguments allows no command. Each command belongs to a group (`Memory`, `Cpu`, `Load`, `Clock`, `Disks`, `KernelMemory`) that must be named in the constructor; `process_usage` needs a listed pid or uid.
- The API has no free-form parameters: arguments are a `Bool` and an `Int32` pid. There is no sysctl name, path or buffer size the client chooses, so there is nothing to inject and no way to read a sysctl that is not wrapped.
- `process_usage` checks the allow-list before it says whether a pid exists (`Denied` for every unlisted pid, existing or not). A uid match uses the real and the effective uid of the process.
- Declared errors only carry a command name or a pid; the text of a kernel failure stays in the service's STDERR (`Unavailable`). Undeclared exceptions reach the client as "internal error".
- Replies are bounded by the host (a few hundred zones or disks) and by the edge's `max_frame` (1 MiB); the codec decodes defensively. Arrays are decoded by `Privsep::Codec` (at most 65536 elements, never larger than the message).
- `Denied` and `NoSuchProcess` are declared `benign: true`: an expected refusal does not spend the edge's `error_budget` / `error_rate` (privsep THREAT SVC-7), so a client can probe denied commands without being cut off; `rate` and `max_in_flight` apply to every call and bound the probing (see HOST-S4).
- Floats cross as their IEEE bits, the run time as unsigned nanoseconds; counters that could be negative are clamped before encoding (`queue_length`), so an odd kernel value cannot make the encoder raise.
- Process: unprivileged user, empty chroot, `Privsep.harden!`. It does not enter capability mode (see the README for the probe), so this is the sandbox.

## Residual risks

### HOST-S1 The service cannot run in capability mode
- Severity: low
- Status: accepted
- Class: confinement
- Impact: a compromised service process keeps the ambient authority of its user (`nobody`): open paths below its chroot (empty), fork, create sockets. `sysctl(2)` is open to it: it can read any sysctl the user may read, and set none.
- Why: `sysctl(2)` by MIB and libdevstat, libmemstat, libprocstat are refused in capability mode; Casper's sysctl service only covers scalar names. Verified in `spec/services/host_spec.cr`.
- Mitigation: run as `nobody` in an empty chroot with `harden`; keep the service in its own process; in a graph it is `process :host do sandbox false ... end`.

### HOST-S2 pid reuse between the uid check and the sample
- Severity: info
- Status: accepted
- Class: race
- Impact: `process_usage` looks the process up once to check its uid and again inside `ProcessSampler#sample`. A process that exits and whose pid is reused in between could be sampled although its uid is not allowed. The figures are `%cpu`, RSS, VSZ, runtime, thread count and the command name (`ki_comm`).
- Mitigation: none needed for a pid allow-list (the pid is the identity); for a uid list the window is microseconds and FreeBSD hands out pids sequentially by default (`kern.randompid` off), so a pid is reused only after the pid space wraps (unless `kern.randompid` is set).

### HOST-S3 Information the allowed groups reveal
- Severity: info
- Status: accepted
- Class: information disclosure
- Impact: `memory_zones` shows kernel allocator internals (zone names, sizes, failure counts), `disks` shows device names and I/O volume, `boot_time` and `uptime` identify the host. Grant these groups only to clients that may see them.

### HOST-S4 CPU cost of `memory_zones` and `disks`
- Severity: info
- Status: open
- Class: denial of service
- Impact: libmemstat and libdevstat walk kernel tables each call (libmemstat can take milliseconds on a large machine, and spins on some jails). The edge's `rate` and `max_in_flight` limits are the control; they are off by default for `rate`. Set `limits: {rate: ...}` on the edge when the client is not trusted.
