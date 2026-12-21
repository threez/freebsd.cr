# FreeBSD::Services::Unbound

Control of a local [unbound(8)](../../unbound/README.md) (`local_unbound`)
as a privsep service. The service holds the connection to unbound's
remote-control socket and the directory descriptor of `conf.d`; a client
asks it to add or remove local zones and records inside suffixes, types and
limits the operator configured, and to persist a zone to `conf.d`. It wraps
`FreeBSD::Unbound` (`Control`, `Record`, `Zone`, `Config::HEADER`) and
`SafeFS.replace_file`.

```crystal
require "freebsd/services/unbound"

alias SU = FreeBSD::Services::Unbound
```

## Commands

`SU::Api` is declared with `Privsep.service`; `SU::Api::Client` is the typed
client and `SU::Server` the handler.

| Command | Arguments | Returns | Allowed when |
| --- | --- | --- | --- |
| `status` | | `StatusInfo(version, pid : UInt32?, running?, fields : Hash(String, String))` | `status: true` |
| `local_data` | `RecordData(name, ttl, type, rdata)` | | name below a suffix, type in `record_types`, `ttl <= max_ttl`, below `max_records` |
| `local_data_remove` | `name` | | name below a suffix |
| `local_zone` | `name`, `type` (`"static"`, ...) | | name below a suffix, type in `zone_types` |
| `local_zone_remove` | `name` | | name below a suffix |
| `list_local_data` | | `Array(RecordData)` | `zones` not empty; only records below a suffix |
| `reload` | | | `reload: true` |
| `persist` | `zone` | `Bool` (the file changed) | `persist_dir` given, name below a suffix |
| `unpersist` | `zone` | `Bool` (a file was removed) | same |

`persist` takes the zone as unbound holds it right now (its type from
`list_local_zones`, its records from `list_local_data`, minus those of a more
specific zone) and writes `<zone>.conf` (`lab.example.conf`) with
`Zone#config_text`: a managed-file header and a `server:` clause that
unbound's `include:` picks up. The client never sends config text. An
unchanged file is not rewritten. `persist` and `unpersist` refuse
(`NotManaged`) to touch a file that does not start with the library's header
or is a symlink or not a regular file. Only `persist` writes; it does not
reload.

`local_data` values: for `A`, `AAAA`, `CNAME`, `NS`, `PTR`, `MX` the rdata is
validated by the typed `Record` constructors (an address, a fqdn target,
`"10 mail.lab.example"`); `TXT` rdata is plain text and the service escapes it;
any other allowed type goes through the raw `Record.new`, which refuses quotes,
line breaks, NUL and a trailing backslash but does not check the data against
the type. Names are normalized to a lower case fqdn.

Errors (declared): `Denied (command, what)`, `Invalid (what)`,
`LimitExceeded (limit)`, `NoSuchZone (zone)` and `NotManaged (file)` are
*benign* (expected refusals: they do not spend the client's error budget);
`CommandFailed (command, response)` (unbound answered `error ...`),
`Unreachable` (control socket) and `PersistFailed (file)` count as ordinary
errors.

## Limits (default: deny everything)

```crystal
server = SU::Server.new(
  control,                                  # a FreeBSD::Unbound::Control (see below)
  zones: ["lab.example"],                   # suffixes: lab.example and everything below
  record_types: ["A", "AAAA", "TXT"],
  zone_types: [FreeBSD::Unbound::ZoneType::Static],   # the default
  max_ttl: 3600, max_records: 200,
  persist_dir: conf_d,                      # IO::FileDescriptor of /var/unbound/conf.d
  status: true, reload: false)
```

An empty `zones` or `record_types` allows nothing. A denied command raises
`Denied` and never reaches unbound (`spec/services/unbound_spec.cr` checks
that the control socket saw no request). `max_records` counts the records
below the suffixes right now (read from unbound) and lets an identical record
through. State-changing commands run under a lock.

## Starting it and confinement: Capsicum, with two descriptors

The service **runs in capability mode**. The launcher opens, before
`cap_enter`:

1. a descriptor of the directory that holds the control socket
   (`/var/run`, rights `CAP_LOOKUP | CAP_CONNECTAT`), and builds
   `FreeBSD::Unbound::Control.at(dir_fd, "local_unbound.ctl")`. unbound
   answers one command per connection, so one connected descriptor would
   serve one command; `Control.at` instead makes a socket and uses
   `connectat(2)` relative to the directory for each command, which capability
   mode allows. (`Control.connected(socket)` is the one-shot form.)
2. optionally the `conf.d` directory descriptor (rights from capsicum(4)
   for `openat` with `O_CREAT`, `fstat`, `fchmod`, `fsync`, `read`, `write`,
   `renameat` source and target, `unlinkat`; the spec uses a descriptor with
   all rights).

As a graph process (`spec/services/fixtures/unbound_launch.cr`):

```crystal
FreeBSD::Sandbox.define do
  talks_to :unbound
  process :unbound do
    directory "ctl", "/var/run", rights: [:connectat]
    directory "conf", "/var/unbound/conf.d",
      rights: [:create, :read, :write, :fchmod, :fsync, :unlinkat, :renameat_source, :renameat_target]
    serves FreeBSD::Services::Unbound::Api, with: -> {
      FreeBSD::Services::Unbound::Server.new(
        FreeBSD::Unbound::Control.at(FreeBSD::Sandbox::Processes::Unbound.ctl.fd, "local_unbound.ctl"),
        zones: ["lab.example"], record_types: ["A", "AAAA", "TXT"],
        persist_dir: FreeBSD::Sandbox::Processes::Unbound.conf, status: true)
    }
    user "unbound-admin" # after the directories are open
  end
end
```

(`:renameat_source` / `:renameat_target` are the rights `SafeFS.replace_file`
needs; `FreeBSD::Sandbox::Processes::Unbound.conf` is a `Capsicum::Directory`,
accepted by `persist_dir:` as well as an `IO::FileDescriptor`.) As a
standalone daemon the same `Server` runs under `Privsep::Daemon.run(Api,
-> { Server.new(...) }, socket: ..., allow_uids: [...])`; build the `Control`
there with `Control.new(path)` (the daemon is not in capability mode unless
you enter it after `start`).

The in-process spec runs the whole handler inside `in_sandbox_child` after

`Capsicum.sandbox!`: every command and `persist`/`unpersist` work, opening
the control socket by path (`Control.new(path)`) fails with `ConnectionError`
and opening a file by path fails with `File::Error`.

The socket `/var/run/local_unbound.ctl` is root-only, so the launcher that
opens the directory (and the process that holds it) are root or a user that
can reach it. After `cap_enter` the process only has what it was given; a
user drop (`user "unbound-admin"`) after opening the descriptors is
recommended. TCP control (`host@port`) needs the network and TLS: not
supported by this service (use a `Control` with a TLS context only in a
process that is not in capability mode).

## Specs

`spec/services/unbound_spec.cr`: an in-memory fake control server on a
`UNIXServer`, driven over an in-process edge pair. Deny-by-default, the
allow-lists (suffix, type, TTL, zone type, status, reload), invalid names and
data, `max_records`, filtered listing, unbound errors, an unreachable socket,
persist/unpersist (unchanged file, sub-zones, foreign file, symlink,
permissions), `Control.connected`, and the capability-mode run described
above. Against a real `local_unbound` only a root run could show the
protocol; the existing `spec/unbound` root specs cover `Control` itself.

`spec/services/unbound_launch_spec.cr` starts the graph above as a built
fixture (a fake unbound control socket lives in the spec process): the
process is in capability mode, `status`, `local_zone`, `local_data`,
`list_local_data`, `persist` / `unpersist` and `reload` work through the two
descriptors, and a name outside the suffix is `Denied`. A second example
serves the same handler through `Privsep::Daemon` on a temporary socket and
shows that 200 denied calls do not trap the client.

## Security

Threats, controls and residual risks: [THREAT.md](THREAT.md).
