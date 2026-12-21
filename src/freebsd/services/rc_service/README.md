# FreeBSD::Services::RcService

A service that starts, stops, restarts, reloads and queries rc scripts by
name, like `service(8)`, with allow-lists for the services and the actions.
The client speaks nvlist only: a service name, an action (one rpc each) and a
`force` flag. It never sends a path, an argument list or a shell string. It
wraps `FreeBSD::RC::Service` (script lookup, `one<action>`, clean environment,
jail or chroot).

```crystal
require "freebsd/services/rc_service"
```

## API

A script that exits non-zero is an answer (`Outcome#exit_status`), not an
error.

| Command | Arguments | Returns |
| --- | --- | --- |
| `status` | `name` | `Outcome` (`exit_status`, `output`, `truncated`) |
| `start`, `stop`, `restart`, `reload` | `name`, `force : Bool` | `Outcome`; `force` runs `one<action>` |
| `running` | `name` | true when `onestatus` exits 0, false when 1 (`Failed` otherwise) |
| `limit` | `services : Privsep::NameList` | narrows the services of the handler to concrete names the configuration allows (never widens) |

Errors (`Api::...`): `Denied(what, name)` (`what` is `service`, `action` or
`force`), `NotCapable(reason)` (a `limit` that would widen) and `NotFound(service)`
are benign (expected refusals: they do not spend the peer's error budget);
`Invalid(reason)` and `Failed(reason)` do.

## Configuration (`Server.new(...)`)

| Option | Default | Meaning |
| --- | --- | --- |
| `services` | `[]` | script names it may run, exact or with `*` (`"nginx"`, `"php*"`) |
| `actions` | `[]` | from `status`, `start`, `stop`, `restart`, `reload` (`running` is a `status`) |
| `force` | false | allow `force: true` |
| `jail` | nil | a `Jail::Handle`: scripts run inside it |
| `root` | nil | a path: scripts run under `chroot(8)` of it |
| `trusted_root` | false | needed for a `root` other than `/` without a jail (15.2 rule), else `UntrustedRootError` at construction |
| `max_output` | 64 KiB | bytes kept of each of a script's output streams |

An empty configuration allows nothing. A name is first matched against
`services` (`*` matches letters, digits and `_.+-`, never `/`), only then
passed to `RC::Service`, which refuses anything that looks like a path.

## How to start it

```crystal
server = FreeBSD::Services::RcService::Server.new(
  services: ["nginx", "php*"], actions: ["status", "restart", "reload"])
a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
FreeBSD::Privsep::Edge.new(b, peer: "main", local: "rc-service", dispatcher: server).start
client = FreeBSD::Services::RcService::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "rc-service", local: "main").start)
client.restart("nginx", false).success?
```

As a privileged process of a `Sandbox.define` graph (`sandbox false`: no
`cap_enter`, see Confinement), with the configuration as `args:` and no
subclass:

```crystal
FreeBSD::Sandbox.define do
  talks_to :rc
  process :rc do
    sandbox false
    serves FreeBSD::Services::RcService::Api, with: FreeBSD::Services::RcService::Server,
      args: {services: ["nginx", "php*"], actions: ["status", "restart", "reload"]}
  end
end
```

`spec/services/fixtures/rc_service_graph.cr` is a working program. As a
standalone daemon: `Privsep::Daemon.run(Api, -> { Server.new(...).as(Api::Handler) }, socket: "/var/run/rc-service/rcs.sock", allow_uids: [0])`,
one handler per client; its `limit` is then the limit of that connection.

## Confinement

**Not Capsicum.** The service must `exec` rc scripts (`/etc/rc.d/*`,
`/usr/local/etc/rc.d/*`, which start daemons, mount, load modules) and read
the file system by path, which capability mode forbids. It is a root process
(root is what rc scripts need). Its limits are therefore policy, not the
kernel: the allow-lists above, the clean environment `RC::Service` gives the
script (`PATH`, `HOME=/`, `TERM`), a bounded output, and the privsep edge
(`rate`, `max_in_flight`, `max_frame`). Run it in its own process with
`harden` (no ptrace, no core) and drop whatever it does not need
(`Privdrop` cannot, it must stay root). For a tenant, give it a `jail:` so
the scripts run inside the jail.

## Security

Threats, controls and residual risks: [THREAT.md](THREAT.md).
