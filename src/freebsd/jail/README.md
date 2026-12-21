# FreeBSD::Jail

Create, inspect, update and remove [jails] from Crystal, on top of
[libjail(3)] from the FreeBSD base system.

```crystal
require "freebsd/jail/all" # core plus every feature; or require freebsd/jail and just the ones you use
```

> **Platform:** FreeBSD only. `FreeBSD::Jail::SUPPORTED` reports whether
> libjail is available; on other platforms every call raises
> `FreeBSD::Jail::UnsupportedPlatformError`.

Parameters use the names and value syntax of [jail(8)] (`"host.hostname"`,
`"allow.raw_sockets"`, `"ip4.addr"`, …). libjail resolves every name to its
kernel type through the `security.jail.param.*` sysctl tree. A misspelled
name or an unparsable value therefore raises *before* any jail is touched.
Kernel failures carry the kernel's own message from `jail_set(2)`'s `errmsg`.

## Quick start

```crystal
require "freebsd/jail"

web = FreeBSD::Jail.create "web" do
  path "/jails/web"
  hostname "web.example.org"
  ip4 "192.0.2.10"
  securelevel 2
  deny :raw_sockets
end                                  # persistent unless `persist false`

web.jid                              # => 7
web.hostname                         # => "web.example.org"
web.ip4                              # => ["192.0.2.10"]
web["securelevel"]                   # => "2"
web.get("persist", "enforce_statfs") # => {"jid" => "7", "persist" => "true", ...}
web.to_h                             # every parameter, like `jls -n`

web.update { hostname "www.example.org" }

FreeBSD::Jail.find("web")            # => FreeBSD::Jail::Handle?
FreeBSD::Jail.find(7)
FreeBSD::Jail.all.map(&.name)        # => ["web", ...]

web.run("hostname", output: STDOUT)  # runs inside the jail

web.remove                           # kills the jail's processes
```

## Declaring jails

The block of `Jail.create`, `Jail.spec`, `Jail.update` and `Handle#update`
is evaluated against a `Jail::Spec`. Each directive records one jail(8)
parameter, so a misspelled directive is a compile error. Locals and methods
of the surrounding code stay reachable inside the block.

| Directive | Parameter(s) |
| --- | --- |
| `path "/jails/web"` | `path` (create-only) |
| `hostname`, `domainname`, `hostuuid`, `hostid` | `host.*` |
| `host :new` / `:inherit` | `host` |
| `ip4 "192.0.2.1", addr2, …` / `ip6 …` | `ip4.addr` / `ip6.addr` |
| `ip4 :inherit` / `:new` / `:disable` (also `ip6`) | `ip4` / `ip6` |
| `vnet` / `vnet :inherit` | `vnet` (create-only) |
| `securelevel 3`, `enforce_statfs 2`, `devfs_ruleset 4` | the same names |
| `children max: 0` | `children.max` |
| `allow :raw_sockets, :mount, :mount_devfs, "mount.zfs"` | `allow.raw_sockets`, `allow.mount`, `allow.mount.devfs`, `allow.mount.zfs` |
| `deny :set_hostname` | `allow.noset_hostname` |
| `sysvshm` / `sysvsem` / `sysvmsg` (`:new`, `:inherit`, `:disable`) | the same names |
| `mac_do "uid=1001>uid=0"` (rules, validated), `mac_do :inherit` | `mac.do.rules`, `mac.do` (needs mac_do, see [`freebsd/mac`](../mac/README.md)) |
| `persist` / `persist false` | `persist` / `nopersist` |
| `meta "key", "value"` / `env "key", "value"` (`nil` removes) | `meta.key` / `env.key` (FreeBSD 15) |
| `jid 42`, `osrelease "14.3-RELEASE"`, `osreldate 1403000` | the same names (create-only) |
| `param "any.name", value` | anything else, checked against the kernel |
| `limit :memoryuse, "512m"` / `limits { maxproc 50 }` | not a parameter: rctl(8) rules for the jail, see [`freebsd/rctl`](../rctl/README.md) |
| `mount "/usr/src", read_only: true`, `mount "/data", at: "/var/db"`, `mount_tmpfs`, `mount_devfs`, `mount_procfs`, `mount_fdescfs`, `mount spec` | not a parameter: filesystems mounted below `path` before the jail is created, see [`freebsd/mount`](../mount/README.md) |
| `devfs_rules { include_ruleset 4; unhide "pf" }` | the jail's own devfs ruleset, defined before creation and set as `devfs_ruleset`, see [`freebsd/devfs`](../devfs/README.md) |
| `cpus "0-3"`, `cpus 2..3, domains: 0, policy: :first_touch` | not a parameter: the jail's cpuset, set right after creation, see [`freebsd/cpuset`](../cpuset/README.md) |
| `vnet_interface epair_b { address "192.0.2.2/24"; up }`, `loopback`, `default_route "192.0.2.1"`, `route "10.0.0.0/8", via: …`, `routes { blackhole … }` | not parameters: interfaces moved into the jail's vnet and configured there, lo0, and routes, right after creation (they imply `vnet`); a wg interface's block also takes WireGuard directives (`private_key`, `peer`, …), see [`freebsd/net`](../net/README.md#jails) and [WireGuard](../net/README.md#wireguard) |

```crystal
spec = FreeBSD::Jail.spec("db") do  # build without creating
  path "/jails/db"
  ip4 :inherit
end
spec.params   # => [{"name", "db"}, {"path", "/jails/db"}, {"ip4", "inherit"}]
db = spec.create

FreeBSD::Jail.update("db") { securelevel 3 }
```

jail(8)'s `exec.*`, `mount.*`, `interface` and `vnet.interface` settings
are features of the jail(8) tool, not kernel parameters. The `mount`
directives above cover `mount.*` and `vnet_interface` covers
`vnet.interface`; `Handle#in_vnet { … }` configures a running vnet jail's
network with `freebsd/net`. Start services with `Handle#run` or
`Handle#spawn`; `Handle#processes` lists what runs in the jail
([`freebsd/procstat`](../procstat/README.md)).

The hash and named-argument forms take raw jail(8) names:
`Jail.create({"name" => "web", "path" => "/jails/web"})` or
`Jail.create(name: "web", "host.hostname": "web.example.org")`.

## Jail descriptors and ephemeral jails

On FreeBSD 15 a jail can be held through a *jail descriptor*. Unlike a jid,
it can never end up pointing at another jail that later reuses the id. An
*owning* descriptor also removes its jail when it is closed.

```crystal
# Ephemeral: created with an owning descriptor, removed when the block ends
# (also when it raises), together with every process inside.
spec = FreeBSD::Jail.spec("build") { path "/jails/build"; ip4 :disable }
FreeBSD::Jail.with(spec) do |jail|
  jail.run("make", ["-C", "/src"], output: STDOUT, error: STDERR)
end

# A handle that operates through a descriptor.
jail = FreeBSD::Jail.create("svc", descriptor: true) { path "/jails/svc" }
jail.descriptor           # => #<FreeBSD::Jail::Descriptor fd=5>
jail.close                # jail keeps running

owner = FreeBSD::Jail.open("svc", owning: true)
owner.try &.close         # removes "svc"
```

- A `Handle` with a descriptor sends `get`, `update`, `remove`, `spawn`,
  `fork` and `attach!` through it (`JAIL_USE_DESC`, `jail_attach_jd`,
  `jail_remove_jd`).
- Descriptors are close-on-exec, so commands started in the jail never
  inherit them.
- Creating owning descriptors needs root. A plain descriptor for an
  existing jail does not.

## Watching jails

`Handle#watch` and `Jail.watch` report parameter changes, attached
processes, new child jails and removal through kqueue (`EVFILT_JAILDESC`
on a handle's descriptor, `EVFILT_JAIL` on a jid). Events that arrive
between two waits are merged into one `Notification`.

```crystal
watcher = jail.watch(:attach | :child)
note = watcher.wait(5.seconds) # nil on timeout
note.try &.attached_pid        # nil when several processes attached
watcher.close

# Block until the jail goes away, seeing every change on the way.
jail.watch do |note|
  puts note.events             # Set, Attach, Child, Remove
end

FreeBSD::Jail.watch(0)         # the jail this process runs in
```

- The removal is always reported and ends the watch (`#each`, the block
  form).
- A descriptor watch ends silently when the descriptor is closed, which
  `#remove` and `#close` both do; watch by jid to see such a removal.
- `wait` runs on its own thread (`Fiber.syscall`), so other fibers keep
  running.

## Entering a jail from a sandboxed program

`Jail.enter(name) { … }` creates a jail from the DSL with an owning
descriptor and moves the current process into it. The jail is removed when
the process exits. `Jail.enter(name)` joins an existing jail. The `jail`
directive of [`FreeBSD::Sandbox.define`](../sandbox/README.md) uses it to give
every privilege-separated process its own jail before the privilege drop and
`cap_enter`.

## Running code inside a jail

Three ways in, all built on `Capsicum.pdfork`, so the jailed process is
controlled through a process descriptor. They need the single-threaded
runtime (`-D without_mt`).

```crystal
web = FreeBSD::Jail.find!("web")

# Run a command and wait, like Process.run. The command is resolved *inside*
# the jail, and output can go to any IO.
buffer = IO::Memory.new
status = web.run("hostname", output: buffer)
buffer.to_s # => "web.example.org\n"

# Start a command and keep going, like Process.new.
nginx = web.spawn("/usr/local/sbin/nginx", ["-g", "daemon off;"],
  env: {"TZ" => "UTC"}, chdir: "/usr/local/www", error: :pipe)
nginx.error.try &.gets
nginx.kill
nginx.wait # => Process::Status

# Fork a Crystal block into the jail.
pd = web.fork { System.hostname == "web.example.org" ? 0 : 1 }
pd.wait # => Process::Status (exit 0)

# Or move the current process in for good.
web.attach!
```

- `spawn` and `run` take `args`, `env` (the command gets a minimal environment, `PATH`,
  `HOME=/` and `TERM`, plus `env`; `clear_env: false` merges `env` into the
  caller's whole environment instead), `chdir` (relative to the jail root, which is also
  the default), and `input`, `output` and `error`. Each stream can be
  `Process::Redirect::Close` (the default), `Inherit` or `Pipe`, or any
  `IO`; an IO that is not a file descriptor is copied in a fiber.
- The command starts in a new session (`setsid`), without the caller's
  controlling terminal, so it cannot feed input to the caller's shell
  (TIOCSTI); `new_session: false` keeps the terminal (an interactive shell).
  `spawn`, `run` and `fork` mark every descriptor above 2 that is not
  close-on-exec as close-on-exec in the child, so a library's descriptor
  (libvmmapi, a directory) is not inherited by the command. `groups:` replaces
  the caller's supplementary groups (`[] of UInt32` for none); without it they
  are kept. `fork` replaces the child's environment the same way. With
  `clear_env: false` the caller's secrets (`SSH_AUTH_SOCK`, ...) reach the
  command: only for trusted commands. Mount destinations containing `..` are refused.
- Failures while entering the jail or starting the command are raised in
  the parent, not hidden in an exit status: `NotFoundError` (the jail is
  gone), `PermissionError`, `ExecError` (command missing or not
  executable), or `Error` for a bad `chdir`.
- `Jail::Process#close`, or garbage collection, SIGKILLs a command that is
  still running, unless it was spawned with `daemon: true`.
- `fork` returns the `Capsicum::ProcessDescriptor`. The block's `Int32`
  return value is the exit code.
- `attach!` is irreversible: the process now has the jail's root,
  hostname, network and restrictions.

## Throttling a jail

`Handle#throttle` limits a jail's network bandwidth with two dummynet
pipes, one for traffic into the jail and one for traffic out of it. It
can also limit CPU and disk I/O with rctl.

```crystal
jail = FreeBSD::Jail.find!("web")
throttle = jail.throttle(download: 50_000_000, upload: 10_000_000, # bits per second
  delay: 20.milliseconds, cpu: 50, write_bps: "20m")
throttle.download.try &.bandwidth # => 50000000
throttle.rules.map(&.to_s)        # the pf rules, see below
throttle.limits.map(&.to_s)       # => ["jail:web:pcpu:deny=50", "jail:web:writebps:throttle=20971520"]
jail.throttle?                    # the current settings, or nil
jail.unthrottle
```

pf sends the traffic through the pipes with `match` rules in the anchor
`throttle/<jail name>`. A `match` rule only picks the pipe; your other
rules still decide whether a packet passes. The rules match:

- for a VNET jail, on the host side of each of its epairs, or on the
  interfaces given with `interface:`;
- for any other jail, on its own addresses. A jail that shares the host's
  addresses (`ip4 inherit`) cannot be throttled this way.

Two things must be set up first, and `throttle` raises `ThrottleError`
otherwise:

- pf must be enabled.
- The main rule set must call `anchor "throttle/*"`, placed before any
  `quick` rule that would stop the evaluation first.

Pass `check_pf: false` to skip this check, for example when a nested
anchor calls `throttle/*`.

Calling `throttle` again replaces all of its settings, and settings you
leave out are removed. The pipes keep their numbers and are reconfigured
in place, so connections that are already shaped get the new rates right
away. Changed pf rules only apply to new connections.

`cpu` is a percentage of one core: rctl's `pcpu` with the deny action,
which slows the jail down. `read_bps`, `write_bps`, `read_iops` and
`write_iops` use rctl's throttle action. Calling `throttle` replaces only
the jail's rctl rules for these resources with these actions; other rctl
rules are left alone. rctl needs `kern.racct.enable=1`.

`unthrottle` removes the pf rules, the pipes and those rctl rules. It also
removes the pf states of the jail's addresses, because dummynet drops the
packets of a state whose pipe no longer exists. Removing a jail does not
remove its throttle: `Throttle.all` lists every throttle, including those
of jails that are gone, and `Throttle.remove(name)` removes one.

Pipes are numbered from `Throttle::PIPES` (40000 to 59999). The
[`examples/dummynet/throttle_jail.cr`](../../../examples/dummynet/throttle_jail.cr)
example throttles a VNET jail and measures a transfer in each direction.

## Values

Values are converted to jail(8) syntax with `Jail.param_value`:

| Crystal | Sent as |
| --- | --- |
| `String` | as is |
| `Bool` | `true` / `false`; `false` becomes the `no` form (`nopersist`) |
| `Int` | decimal |
| `Jail::Sys` / `Symbol` | `disable` / `new` / `inherit`, for jailsys params such as `host`, `ip4`, `vnet` |
| `Socket::IPAddress` | its address |
| `Array` / `Enumerable` | comma-separated; an empty list clears the parameter |
| `nil` | no value (sets a bool; removes a `meta.key` / `env.key`) |

Reads return strings in the same syntax. `Handle` adds typed helpers for
the common parameters: `name`, `path`, `hostname`, `parent`, `persist?`,
`dying?`, `ip4` and `ip6`.

Use `Jail::Value` to build a hash with mixed value types:

```crystal
params = {"name" => "db", "path" => "/jails/db", "persist" => true} of String => FreeBSD::Jail::Value
FreeBSD::Jail.create(params)
```

## Parameter catalogue

```crystal
FreeBSD::Jail.params              # => Array(ParamInfo), all params the kernel knows
info = FreeBSD::Jail.describe("ip4.addr")
info.type                         # => ParamInfo::Type::IPv4
info.array?                       # => true
FreeBSD::Jail.describe("path").updatable?  # => false (create-only)
FreeBSD::Jail.describe("parent").settable? # => false (read-only)
```

## Low level

`Jail.set(params, flags)` is `jail_set(2)` with arbitrary `Jail::Flags`
(`Create`, `Update`, `Attach`, `Dying`, and on FreeBSD 15 the descriptor
flags). It returns the jid.

## Errors

All errors inherit from `FreeBSD::Jail::Error` (`#op`, `#errno`, and the
kernel's message):

| Class | When |
| --- | --- |
| `UnknownParamError` | the kernel does not know the parameter name (`#param`) |
| `InvalidParamError` | a bad value or inconsistent parameters (EINVAL) |
| `NotFoundError` | no such jail |
| `ExistsError` | a jail with that name or jid already exists |
| `PermissionError` | not root, or not allowed from inside this jail |
| `ResourceError` | out of jail ids, or `children.max` reached |
| `ExecError` | `spawn` could not execute the command inside the jail |
| `ThrottleError` | `throttle`: pf is not enabled or does not call `throttle/*`, or no pipe numbers are free |
| `SystemError` | any other errno |

## Notes

- Creating, updating and removing jails requires root on the host, or in a
  parent jail with `children.max` > 0. Listing and reading parameters
  works unprivileged.
- libjail keeps its last error message in a process-global buffer, so do
  not call into `FreeBSD::Jail` from several threads at once.

[jails]: https://docs.freebsd.org/en/books/handbook/jails/
[libjail(3)]: https://man.freebsd.org/cgi/man.cgi?query=jail&sektion=3
[jail(8)]: https://man.freebsd.org/cgi/man.cgi?query=jail&sektion=8

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
