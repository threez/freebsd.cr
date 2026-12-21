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
  resources only) or a signal (`:sigterm`, `Signal::XCPU`). `:devctl`
  reports matches to devd(8); receive them with
  [`FreeBSD::Devd::Connection#each_rctl`](../devd/README.md#rctls-devctl-action).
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

## rctl.conf

`Rctl.load_conf` does what `service rctl start` does with
[rctl.conf(5)]: one rule per line in rctl(8) syntax (subject
abbreviations, user names and units allowed), only the first word of a
line counts, lines starting with `#` are comments. Loading is all or
nothing, and a bad line raises `ParseError` naming the file and line.

```crystal
FreeBSD::Rctl.read_conf                     # parse /etc/rctl.conf, add nothing
FreeBSD::Rctl.load_conf                     # add its rules
FreeBSD::Rctl.load_conf(replace: true)      # exactly its rules (service rctl restart);
                                            # the old ones come back if loading fails
FreeBSD::Rctl.parse_conf(text)              # => Array(Rule)
File.write(FreeBSD::Rctl::CONF_PATH, FreeBSD::Rctl.to_conf) # persist the current rules
FreeBSD::Rctl.clear                         # remove every rule (service rctl stop)
```

`Rctl.add(String)` and `Rule.parse` take the same rctl(8) syntax.

## Settings

The `kern.racct.*` sysctls tune enforcement. Reading them needs no
privilege; `configure` (root) changes them at runtime and sets them back
when the kernel refuses one. `kern.racct.enable` itself is a boot tunable
(`Rctl.enabled?`).

```crystal
s = FreeBSD::Rctl.settings
s.throttle_pct       # penalty for a process's consumption, percent
s.throttle_pct2      # penalty for its container's (user, jail, …), percent
s.throttle_min_time  # shortest / longest throttling sleep, as Time::Span
s.throttle_max_time  # (throttle_min / throttle_max are in ticks of s.hz)
s.log_rate_limit     # log / devctl action messages per second
s.devctl_rate_limit
s.pcpu_threshold     # %CPU above which a process can be throttled
s.maxbufsize         # largest rctl answer, bytes

FreeBSD::Rctl.configure do
  throttle_pct 50
  throttle_max 500.milliseconds # or ticks: throttle_max 500
  log_rate_limit 100
end
```

## Not covered

- rctl(8)'s `-h` humanized output.

[rctl(8)]: https://man.freebsd.org/rctl/8
[rctl(2)]: https://man.freebsd.org/rctl_add_rule/2
[rctl.conf(5)]: https://man.freebsd.org/rctl.conf/5

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
