# FreeBSD::Devd

Events from devd(8): what the kernel reports through devctl(4) — devices
attaching and detaching, interfaces coming and going or changing link
state, ZFS pool events, rctl rules with the `devctl` action, … — read
from devd's client socket, like `cat /var/run/devd.pipe`.

```crystal
require "freebsd/devd"
```

> **Platform:** FreeBSD only. Elsewhere the shard compiles, and opening a
> connection raises `FreeBSD::Devd::UnsupportedPlatformError`.

devd must be running (it is by default; `service devd status`). Its
sockets are world-readable, so no privileges are needed.

## Listening

```crystal
FreeBSD::Devd.listen(system: "IFNET", type: "LINK_UP") do |event|
  puts "#{event.subsystem} is up"
end
```

`listen` opens a connection, yields every event matching the filters until
the block breaks (or devd stops) and closes it again. Filters compare
`system`, `subsystem` and `type`, each a `String` or a `Regex`.

For more control, keep a `Connection`:

```crystal
devd = FreeBSD::Devd.open                       # /var/run/devd.seqpacket.pipe
devd.receive                                    # the next event (nil when devd stops)
devd.receive(5.seconds)                         # … or nil after 5 seconds
devd.wait_for(system: "IFNET", subsystem: "epair0a", type: "ATTACH", timeout: 10.seconds)
devd.each(system: "ZFS") { |event| p event }

events = devd.channel(system: "IFNET")          # a fiber feeds the channel
select
when event = events.receive then p event
when timeout(1.second)
end
devd.close                                      # ends the fiber and closes the channel
```

Reading blocks only the calling fiber. devd sends every event to every
client, so several connections each see everything. `open` prefers the
seqpacket socket and falls back to `/var/run/devd.pipe`; pass a path to
choose. A missing or refusing socket raises `NotRunningError`;
`Devd.running?` checks first.

## Events

`Devd::Event.parse` reads one line, also useful for devd's log or tests:

| Line | `kind` | `system` | `subsystem` | `type` |
|---|---|---|---|---|
| `!system=IFNET subsystem=em0 type=LINK_UP` | `Notify` | `IFNET` | `em0` | `LINK_UP` |
| `+uhub1 at port=2 … on usbus0` | `Attach` | `device` | `uhub1` | `ATTACH` |
| `-da0 at … on umass-sim0` | `Detach` | `device` | `da0` | `DETACH` |
| `? at slot=31 … on pci0` | `Nomatch` | `device` | `""` | `NOMATCH` |

The other `key=value` pairs (a notification's data, a device's location
and pnpinfo) are in `event.data` / `event["key"]`, quoted values
unquoted; words without `=` are in `event.words`. Device events also have
`device` and `parent`; `raw` is the line as devd sent it. Predicates:
`notify?`, `attach?`, `detach?`, `nomatch?`, `matches?(system:,
subsystem:, type:)`.

Common systems: `IFNET` (`ATTACH`, `DETACH`, `LINK_UP`, `LINK_DOWN`,
`RENAME`), `DEVFS` (`CDEV` `CREATE` / `DESTROY`), `ZFS`
(`sysevent.fs.zfs.*`), `RCTL`, `ACPI`, `USB`, `GEOM`, `kern`, `CAM`.

## rctl's devctl action

An rctl rule with the `devctl` action reports a process exceeding it to
devd (once per rule and process, at most
`kern.racct.rctl.devctl_rate_limit` per second). `RctlEvent` decodes it:

```crystal
devd = FreeBSD::Devd.open
FreeBSD::Rctl.jail("build").limit { memoryuse "2g", action: :devctl }

devd.each_rctl do |violation|
  violation.rule      # => jail:build:memoryuse:devctl=2147483648 (Rctl::Rule)
  violation.resource  # => Rctl::Resource::Memoryuse
  violation.pid       # the process
  violation.ruid      # its real user id
  violation.jail      # its jail's name ("0" on the host; host?)
end
devd.receive_rctl(10.seconds)   # one, or nil
event.rctl                      # any Event as an RctlEvent, or nil
```

## Errors

`Devd::Error` is the base. `NotRunningError` (no devd), `ParseError` (from
`Event.parse`; `receive` skips lines that are not events) and
`UnsupportedPlatformError`.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
