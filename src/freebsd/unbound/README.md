# FreeBSD::Unbound

Configure and drive Unbound, the resolver behind `local_unbound(8)`: render
`unbound.conf` text, keep local zones and records, and talk to the running
server over the remote-control socket like `local-unbound-control(8)` does.

```crystal
require "freebsd/unbound"
```

> **Platform:** pure Crystal. Rendering works anywhere and needs no running
> resolver. `Control` needs a running unbound and, for local_unbound's
> socket, root (`service local_unbound onestart`).

## Records and names

```crystal
alias Unb = FreeBSD::Unbound
Unb::Record.a("web.lab.example", "10.0.0.5").to_s
# => "web.lab.example. 3600 IN A 10.0.0.5"
Unb::Record.ptr_for("10.0.0.5", "web.lab.example") # owner 5.0.0.10.in-addr.arpa.
Unb::Record.txt("t.example", %(it's "x"))          # escaped, safe in config
Unb::Record.parse("web.lab.example. 3600 IN A 10.0.0.5")

Unb.reverse_name("10.0.0.5")   # => "5.0.0.10.in-addr.arpa"
Unb.reverse_name("::1")        # => "1.0.0. ... .ip6.arpa"
Unb.ptr_zone("10.0.0.0/24")    # => "0.0.10.in-addr.arpa"
```

Names, addresses and TXT text are validated and escaped, so a record can
never end its `local-data:` string early (`InvalidError`). The raw
`Record.new` / `Record.parse` take the data as given and refuse only quotes,
line breaks, NUL and an unpaired trailing backslash. `ptr_zone`
needs an octet (IPv4) or nibble (IPv6) boundary; classless delegations
raise `InvalidError`.

## Zones: live and durable from the same data

unbound forgets `local_data` added over the control socket when it
restarts. `Zone` keeps the records once and writes them both ways:

```crystal
zone = Unb::Zone.new("lab.example", Unb::ZoneType::Static)
zone << Unb::Record.soa("lab.example", "ns.lab.example", "hostmaster.lab.example")
zone << Unb::Record.ns("lab.example", "ns.lab.example")
zone << Unb::Record.a("ns.lab.example", "10.0.0.1")
zone.set(Unb::Record.a("web.lab.example", "10.0.0.5")) # replaces same owner+type

zone.persist("/var/unbound/conf.d/lab.conf") # => true if the file changed
zone.apply(Unb::Control.new)                   # local_zone + local_datas
zone.unapply(control)                        # local_zone_remove
```

`persist` uses `FreeBSD::AtomicFile.write_if_changed` and writes a
`server:` clause, which `unbound.conf` picks up through an `include:`
(local_unbound's setup includes `/var/unbound/conf.d/*.conf`; check yours).

## Config

```crystal
config = Unb::Config.new
config.interface("127.0.0.1").interface("10.0.0.1")
config.access_control("10.0.0.0/24", "allow")
config.option("do-ip6", false)
config << zone
config << Unb::ForwardZone.new(".", ["9.9.9.9@853#dns.quad9.net"], tls: true)
config << Unb::StubZone.new("corp.example", ["10.9.0.1"])
config.write("/var/unbound/conf.d/lab.conf") # => true if changed
```

## Control

```crystal
control = Unb::Control.new                 # /var/run/local_unbound.ctl
control.status.running?                   # => true
control.local_data(Unb::Record.a("x.lab.example", "10.0.0.9"))
control.local_datas(records)             # one round trip
control.local_data_remove("x.lab.example")
control.local_zone("lab.example", Unb::ZoneType::Static)
control.list_local_data                  # => Array(Record)
control.list_local_zones                 # => [{"lab.example.", ZoneType::Static}]
control.reload
```

The protocol is `UBCT1 <command>\n`, optional data lines ended by an
EOT line (`local_datas`, `local_datas_remove`), the reply read until the
server closes. local_unbound listens on a unix socket with
`control-use-cert: no` (`/var/unbound/control.conf`), so no TLS is
involved. For a TCP control interface pass `"host@port"` and a context
from `Control.tls_context(cert:, key:, ca:)` (untested against a live TLS
server); the server certificate is checked against the `host` of the
address. A TCP address **without** a context raises `InvalidError`: the
protocol is unauthenticated and in clear text then, so it needs an explicit
`insecure: true`.

`Config#option(name, value)` refuses options that load files or code, change
the process identity or weaken DNSSEC with `UnsafeOptionError`: `include`,
`include-toplevel`, `module-config`, `python-script`, `dynlib-file`, `chroot`,
`directory`, `username`, `pidfile`, `logfile`, `root-hints`, `trust-anchor`,
`domain-insecure`, `val-permissive-mode`, the `control-*`, `tls-service-*`,
`dnstap-*`, `cachedb-*`, `redis-*` families and anything ending in `-file`,
`-path`, `-pem` or `-key`. Pass `unsafe: true` (`config.option("chroot", "",
unsafe: true)`) only for names and values written in your program. The typed
builders (`interface`, `access_control`, zones) are unchanged.

Replies starting with `error` raise `CommandError`; an unreachable socket
raises `ConnectionError`.

For a process in capability mode, which cannot open paths:
`Control.at(dir_fd, "local_unbound.ctl")` connects with `connectat(2)`
relative to a directory descriptor (rights `CAP_LOOKUP | CAP_CONNECTAT`)
opened before `cap_enter`; `Control.connected(socket)` serves one command on a
socket that was connected earlier (unbound closes after each answer);
`Control.new(connector)` takes any proc that returns a connected `IO`. See
[services/unbound](../services/unbound/README.md).

## Errors

`Unbound::Error` is the base: `InvalidError` (bad name, address, option),
`ConnectionError`, `CommandError`.

## Notes

- Live `local_data` is lost on restart and by `reload`/`service restart`
  unless it is also in a conf.d file; use `Zone#persist` together with
  `apply`.
- local_unbound runs chrooted in `/var/unbound`; paths in config you write
  there are relative to it.
- dnsmasq (DHCP reservations) is out of scope.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
