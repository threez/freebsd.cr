# FreeBSD::Procstat

Process inspection like [ps(1)] and [procstat(1)], through [libprocstat(3)]
and the `kern.proc` sysctls: processes and threads, open files (with socket
addresses and Capsicum rights), memory maps, command lines, environments,
resource limits and resource usage.

```crystal
require "freebsd/procstat"
```

> **Platform:** FreeBSD only; elsewhere every call raises
> `FreeBSD::Procstat::UnsupportedPlatformError`. Your own processes need no
> privileges. Other users' processes need root (`security.bsd.see_other_uids`
> may hide them entirely), and the environment and memory map of any process
> but your own need debug rights (root, or
> `security.bsd.unprivileged_proc_debug=1`).

## Quick start

```crystal
me = FreeBSD::Procstat.current
me.pid, me.ppid, me.command        # => {4242, 4100, "app"}
me.state                           # => Running
me.resident_size                   # bytes (rss)
me.virtual_size                    # bytes (vsz)
me.runtime                         # CPU time, Time::Span
me.started_at                      # Time
me.rusage.voluntary_switches       # getrusage(2) fields

FreeBSD::Procstat.processes                  # every process (ps ax)
FreeBSD::Procstat.processes(user: "www")     # by user name or uid
FreeBSD::Procstat.processes(jail: 3)         # by jid (or a Jail::Handle)
FreeBSD::Procstat.process(1)                 # raises NotFoundError if gone
FreeBSD::Procstat.process?(pid)              # nil if gone
FreeBSD::Procstat.children(pid)
```

A `Process` is a snapshot from when it was listed (`#reload` takes a new
one). Its fields come straight from `struct kinfo_proc`: ids (`uid`, `ruid`,
`svuid`, `gid`, `svgid`, `groups`, `pgid`, `sid`, `jid`), `command`,
`login`, `emulation`, `state` and `wait_message`, `nice`, `priority`,
`thread_count`, sizes (`virtual_size`, `resident_size`, `text_size`,
`data_size`, `stack_size`), `cpu_percent`, `runtime`, `started_at`, `cpu`,
`fib`, `tty`, `rusage` and `children_rusage`.

## Details

These ask the kernel again and raise `NotFoundError` once the process has
exited, `PermissionError` without the rights above:

| Method | Like | Returns |
|---|---|---|
| `threads` | `procstat -t` | `Thread`: tid, name, state, wait message, CPU, priority, runtime |
| `arguments` | `procstat -c` | the command line |
| `environment` | `procstat -e` | `Hash(String, String)` |
| `executable` | `procstat -b` | the binary's path |
| `files(mmapped: false)` | `procstat -f`, `-C` | `OpenFile`s |
| `cwd`, `root_directory` | `procstat -f` | paths |
| `memory_map` | `procstat -v` | `MapEntry`s |
| `limits` | `procstat -l` | `{soft, hard}` per `Limit` (`nil` = unlimited) |
| `limit_usage` | `procstat -L` | current usage per `Limit` |
| `umask`, `osrel`, `all_groups` | `procstat -s`, `-S` | |

```crystal
me.files.each do |file|
  puts file                         # "3 socket", "cwd vnode /home/app"
  if socket = file.socket           # SocketInfo
    socket.tcp?                     # family/type/protocol predicates
    socket.local_address            # Socket::IPAddress / UNIXAddress
    socket.peer_address             # nil until connected
  end
  file.vnode.try(&.size)            # VnodeInfo for files and directories
  file.rights.try(&.to_a)           # Capsicum rights (procstat -C)
end

me.memory_map.each do |entry|
  puts entry                        # "0x200000-0x299000 r-x vnode /usr/local/bin/app"
  entry.resident_pages
end

soft, hard = me.limits[FreeBSD::Procstat::Limit::OpenFiles]
me.limit_usage[FreeBSD::Procstat::Limit::OpenFiles]   # descriptors in use
```

`OpenFile#fd` is nil for files a process uses without a descriptor; `usage`
says how (`working_directory?`, `root_directory?`, `jail_directory?`,
`text?`, `mmap?`, `tty?`), and `label` gives procstat's name for it (`cwd`,
`root`, `text`, …). `type` is a `FileType` (`vnode?`, `socket?`, `pipe?`,
`pts?`, `kqueue?`, …), `flags` the open flags (`readable?`, `writable?`).
Paths come from the kernel's name cache and are best-effort, as in
procstat(1): a file whose name is not cached (or was removed) has `path`
nil, while `vnode` still describes it.

## Jails and rctl

```crystal
require "freebsd/jail/all"

jail = FreeBSD::Jail.find!("web")
jail.processes.each { |process| puts "#{process.pid} #{process.command}" }

process = FreeBSD::Procstat.process(pid)
process.rctl.usage            # racct usage (FreeBSD::Rctl.process(pid))
process.rctl.limit { memoryuse "512m" }
```

`Jail::Handle#processes` lists what runs in a jail, `Process#rctl` is the
process as an [rctl](../rctl/README.md) subject: racct's counters
(`usage`) next to procstat's view, and per-process limits.

## Errors

All errors are `FreeBSD::Procstat::Error` with `op` and `errno`:
`NotFoundError` (no such process), `PermissionError` (another user's
process, or no debug rights) and `SystemError`.

[ps(1)]: https://man.freebsd.org/cgi/man.cgi?query=ps
[procstat(1)]: https://man.freebsd.org/cgi/man.cgi?query=procstat
[libprocstat(3)]: https://man.freebsd.org/cgi/man.cgi?query=libprocstat

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
