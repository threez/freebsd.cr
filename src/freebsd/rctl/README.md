# FreeBSD::Rctl

Resource limits ([rctl(8)]) on top of the kernel's resource accounting
(RACCT), for processes, users, login classes and jails. Built on the
[rctl(2)] system calls in libc, so nothing extra is linked.

```crystal
require "freebsd/rctl"
```

> **Requirements:** FreeBSD with accounting switched on: put
> `kern.racct.enable=1` in `/boot/loader.conf` and reboot
> (`FreeBSD::Rctl.enabled?` tells). Every call, reads included, needs root
> outside a jail. Without accounting calls raise `NotEnabledError`, without
> root `PermissionError`; on other platforms `UnsupportedPlatformError`.

## Quick start

```crystal
web = FreeBSD::Rctl.jail("web")

web.limit do
  memoryuse "512m"                  # deny allocations beyond 512 MiB
  maxproc 100
  pcpu 50                           # half a core
  writebps "20m", action: :throttle # slow writes down instead of failing
  cputime 1.hour, action: :sigxcpu
  openfiles 1024, per: :process     # per process in the jail
end

web.usage[:memoryuse]     # => 182059008 (bytes)
web.usage[:pcpu]          # => 12
web.rules                 # => [jail:web:memoryuse:deny=536870912, ...]
web.unlimit(:pcpu)        # remove the pcpu rule
web.unlimit               # remove every rule for jail web
```

## Subjects

| Constructor | Subject |
| --- | --- |
| `Rctl.process(pid)` / `Rctl.process` | a process (default: this one); its rules go when it exits |
| `Rctl.user(1001)` / `Rctl.user("www")` | a user (names are resolved to the uid) |
| `Rctl.loginclass("daemon")` | a login class (login.conf(5)) |
| `Rctl.jail("web")` | a jail by name; rules may exist before the jail does |

A `Subject` has `#usage` (`Hash(Resource, Int64)`), `#rules`, `#limit`,
`#unlimit` and, for processes, `#limits`: every rule that applies to the
process, including its user's, login class's and jail's (`rctl -l`).

## Rules

`Rctl::Rule` is one rule in rctl(8) syntax,
`subject:id:resource:action=amount[/per]`:

```crystal
rule = FreeBSD::Rctl::Rule.parse("user:1001:maxproc:deny=10/process")
rule.per  # => Process: every process of uid 1001 may have 10 children
FreeBSD::Rctl.add(rule)
FreeBSD::Rctl.add(FreeBSD::Rctl.user(1001), :memoryuse, "1g", :log)
FreeBSD::Rctl.rules             # every rule ("::")
FreeBSD::Rctl.rules("::pcpu")   # every pcpu rule
FreeBSD::Rctl.limits(pid)       # what applies to a process
FreeBSD::Rctl.remove(rule)
FreeBSD::Rctl.remove("user:1001")
```

- **Resources** are `Rctl::Resource` members (symbols work: `:memoryuse`).
  `#bytes?`, `#seconds?` and `#rate?` tell the unit.
- **Amounts** are integers in the resource's unit, strings with an
  expand_number(3) suffix (`"512m"`, `"2g"`, powers of 1024) or a
  `Time::Span` for `cputime` / `wallclock`.
- **Actions** are `:deny` (default), `:log`, `:devctl`, `:throttle` (rate
  resources only) or a signal (`:sigterm`, `Signal::XCPU`).
- Adding several rules (`limit do … end`, `Rctl.add(rules)`) is all or
  nothing: when the kernel refuses one, the ones already added are removed.

## Jails and bhyve guests

A jail spec takes limits next to its parameters. They are added *before*
the jail is created, so they hold from its first process on. An ephemeral
jail removes them when it ends; a persistent jail's rules stay until removed
(like rctl.conf rules, they outlive the jail):

```crystal
spec = FreeBSD::Jail.spec("build") do
  path "/jails/build"
  limit :memoryuse, "2g"
  limits do
    maxproc 200
    pcpu 100
  end
end
FreeBSD::Jail.with(spec) { |jail| jail.run("make", ["-C", "/src"]) }

FreeBSD::Jail.update("web") { limit :nthr, 1000 }
FreeBSD::Jail.find!("web").rctl.usage # the jail as a subject
```

A bhyve spec limits the bhyve process (applied right after it starts, gone
when it exits), and `Guest#rctl` reads what the guest costs the host:

```crystal
guest = FreeBSD::Bhyve.create("web") do
  cpus 4
  memory "4G"
  limit :pcpu, 200                         # two host cores at most
  limits { writebps "100m", action: :throttle }
end
guest.rctl.usage[:memoryuse]
```

## Not covered

- rctl.conf(5) loading (`service rctl`): rules are added one by one.
- rctl(8)'s `-h` humanized output and its subject abbreviations in output.
- Throttling tunables (`kern.racct.rctl.throttle_*`) and `kern.racct.pcpu`
  details are sysctls, not rctl calls.

[rctl(8)]: https://man.freebsd.org/rctl/8
[rctl(2)]: https://man.freebsd.org/rctl_add_rule/2
