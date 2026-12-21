# FreeBSD::Cpuset

CPU affinity and NUMA memory domain policy, like [cpuset(1)], through the
[cpuset(2)] system calls: for processes, threads, jails, numbered cpusets,
IRQs and memory domains.

```crystal
require "freebsd/cpuset"
```

> **Platform:** FreeBSD only; elsewhere every call raises
> `FreeBSD::Cpuset::UnsupportedPlatformError`. A process may read and
> change its own and its children's CPUs within its set; restricting jails,
> sets and other users' processes needs root.

## Quick start

```crystal
FreeBSD::Cpuset.cpus                   # => [0, 1, 2, 3, 4, 5, 6, 7] (the root set)

worker = FreeBSD::Cpuset.process(pid)
worker.cpus                            # => [0, 1, 2, 3, 4, 5, 6, 7]
worker.cpus = "0-1"                    # pin it (every thread)
worker.available                       # what its cpuset allows
worker.cpuset_id                       # => 3
worker.domains                         # => first-touch:0
worker.set_domains(0, :prefer)         # memory from domain 0, preferably

FreeBSD::Cpuset.jail(jid).cpus = 2..3  # bound everything in a jail
FreeBSD::Cpuset.irq(25).cpus = 1       # route an interrupt
FreeBSD::Cpuset.domain(0).cpus         # the CPUs local to domain 0
```

## Targets

| Constructor | Target |
| --- | --- |
| `Cpuset.process(pid)` / `.process` | a process (default: this one); setting changes every thread |
| `Cpuset.thread(tid)` / `.thread` | a thread (default: the calling one) |
| `Cpuset.jail(jid)` | a jail: its CPUs bound every process in it |
| `Cpuset.set(id)` | a numbered cpuset |
| `Cpuset.irq(n)` | an interrupt (`cpuset -x`) |
| `Cpuset.domain(n)` | a NUMA memory domain (`cpus` = its local CPUs) |

Each `Target` has `#cpus` / `#cpus=` / `#pin` (its mask, `cpuset -g` /
`-l`), `#available` (its set's mask, `-c`), `#cpuset_id`, `#assign(set)`
(move it into a set, `-s`), `#domains` and `#set_domains(domains, policy)`
(`-n policy:domains`, policies `round_robin`, `first_touch`, `prefer`,
`interleave`).

CPUs and domains are given as a number, a range, an array or set, or a
cpuset(1) list string (`"0-3,6"`); `Cpuset.list` and `Cpuset.format`
convert between them.

`Cpuset.create(cpus)` makes a new set for this process (children inherit
it), restricted to `cpus` (root). A process cannot widen its CPUs beyond
its set.

## Jails and bhyve guests

```crystal
spec = FreeBSD::Jail.spec("build") do
  path "/jails/build"
  cpus "0-3", domains: 0, policy: :first_touch  # set before anything runs in it
end
jail = spec.create
jail.cpuset.cpus = "0-7"                         # change it later

guest = FreeBSD::Bhyve.create("web") do
  cpus 2
  memory "2G"
  pin 0, 2          # vCPU 0 on host CPU 2 (bhyve -p 0:2)
  pin 1, 3
  host_cpus "2-3"   # the whole bhyve process on CPUs 2-3
end
guest.cpuset.cpus   # => [2, 3]
```

## Not covered

- `cpuset -C` (create a set for an existing process without forking) beyond
  `Target#assign`.
- Interrupt handler vs. ithread distinction (`CPU_WHICH_INTRHANDLER`,
  `CPU_WHICH_ITHREAD`).

[cpuset(1)]: https://man.freebsd.org/cpuset/1
[cpuset(2)]: https://man.freebsd.org/cpuset/2

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
