# FreeBSD::Services::PF

Port forwards for guests in **one pf anchor**, as a privsep service. A root
process (`/dev/pf` is open to root only) takes typed forwards from a less trusted
client, checks them against a `Policy`, and swaps the anchor in one
transaction. The client never sends rule text. It wraps `FreeBSD::PF` (`load`,
`anchor_called?`, `enable`), `FreeBSD::Kld` and `FreeBSD::RC::Conf`.

```crystal
require "freebsd/services/pf"

policy = FreeBSD::Services::PF::Policy.new(
  anchor: "hosting", uplink: "em0", bridge: "vmswitch",
  network: "10.77.0.0/24", gateway: "10.77.0.1",
  max_forwards: 1024,
  reserved_ports: {22 => "used by SSH", 53 => "used by DNS", 67 => "used by DHCP"},
  guest_ports: {"tcp" => [53], "udp" => [53, 67, 123]},   # what guests may reach on the host
  nat_out: true, icmp_to_host: true, isolate_host: true)
server = FreeBSD::Services::PF::Server.new(policy)
```

## API

| Command | Arguments | What it does |
| --- | --- | --- |
| `prepare` → `Bool` | | `pf.ko`, `pf_enable=YES`, writes the main rule set when there is none (`main_conf`, default `/etc/pf.conf`: it calls the anchor) and loads it natively, also when an earlier run wrote it and pf does not run yet, enables pf. With `reassemble: true` (the default) the file also says `set reassemble yes` and pf is told so at once, so fragments are collected before NAT looks for ports (without it large fragmented packets from a guest are lost, e.g. 4000 byte pings); a file an older version wrote is recognised and rewritten, an operator's own file is not touched (the service logs a hint). False when an existing main rule set does not call the anchor: the forwards would load but never apply. The service then logs the missing lines; with `edit_main_conf: true` it adds them to the operator's file and loads it (`FreeBSD::PF::Conf.ensure_anchor`: only adds lines, checked by `pfctl -n` first; a symlink is refused) |
| `forwards(forwards : Array(Forward))` | `Forward(proto, host_port, address, port)` | Replaces the whole anchor atomically: the fixed rules of the policy plus one `rdr` per forward |
| `rules(forwards, guests : Array(Guest))` | `Guest(tap, address)` | `forwards` plus a source filter per guest, in the same transaction. Needs `guest_taps`. Per guest, before the bridge rules: DHCP requests pass (`no state`), IPv4 from any other address than its own is dropped, IPv6 is dropped (`block_ipv6`, default on), everything else passes `quick` with `no state`; the bridge rules then keep `(if-bound)` states, so one guest's packets cannot ride another's state. `fail_closed: true` also drops everything entering on any other interface of the group `tap` |

| `apply(forwards, guests, ingress : Array(Ingress), binats : Array(Binat))` | `Ingress(proto, first_port, last_port, address, sources)`, `Binat(external, address)` | Everything of `rules` plus the jail rules, in one transaction. Needs `ingress_ports` / `binat_externals` in the policy (see below) |

Errors: `Denied(reason)` (`unconfigured`, `guest filters are off`, `ingress rules are off`, `binats are off`), `Invalid(reason)` (readable:
"host port 2222/tcp is forwarded twice", "host port 53 is used by DNS",
"address is the gateway", ...), `LimitExceeded("forwards")`, `Failed(operation)`.

## Checks on every forward

`max_forwards`; protocol `tcp` or `udp`; host port and port in 1..65535; the
host port not in `reserved_ports` and unique per protocol; the address an IPv4
address inside `network` that is not the network, broadcast or gateway address.

## Checks on every guest

`guest_taps` set (else `Denied("guest filters are off")`); `max_guests`
(`LimitExceeded("guests")`); the tap name matches `guest_taps` entirely and is at
most 15 bytes; the address passes the checks of a forward's; each tap and each
address once. The filters only act when the bridge asks pf about its members:
`net.link.bridge.pfil_member=1` and `net.link.bridge.pfil_local_phys=1` (set them
through the Switch service's `sysctls`). A tap that is not in the list has no rule
and is unfiltered unless `fail_closed` is on.

## Jail rules (`apply`)

For jails that are reached from outside, as typed records: the client never
sends rule text and `apply` replaces the whole anchor, so the caller always
sends the complete lists (one anchor, one transaction; a per-owner anchor would
only add a second place for a lock and a half-applied state).

```crystal
policy = FreeBSD::Services::PF::Policy.new(anchor: "hosting", uplink: "em0", bridge: "vmswitch",
  network: "10.77.0.0/24", gateway: "10.77.0.1", max_forwards: 64, nat_out: true, protect_network: true,
  ingress_ports: [80..80, 443..443, 8000..8999], max_ingress: 64,
  binat_externals: ["192.0.2.10", "192.0.2.11"], max_binats: 8)
pf.apply(forwards, guests,
  [FreeBSD::Services::PF::Ingress.new("tcp", 443, 443, "10.77.0.5", ["198.51.100.0/24"])],
  [FreeBSD::Services::PF::Binat.new("192.0.2.10", "10.77.0.6")])
```

- **`Ingress`**: `pass in quick on <uplink> proto <p> from <sources|any> to <address> port <first>:<last>`.
  The address must be a jail address (inside the network, not its network,
  broadcast or gateway address), the port range inside **one** of the policy's
  `ingress_ports` ranges, at most 16 sources (IPv4 addresses or networks, `any`
  is the empty list), each rule once, at most `max_ingress`. The passes come before
  `protect_network`'s block, so they work with it.
- **`Binat`**: `binat on <uplink> inet from <address> to any -> <external>`. The
  external address must be on the policy's `binat_externals` and is used once, the
  jail address once. The inbound traffic is then filtered on the jail address, so
  an `Ingress` for it is still needed.
- Both are off (`Denied`) until the policy lists ports or addresses.
- A `Binat` needs `binat-anchor "<anchor>"` in the main rule set. The service's own file has it (one an
  older version wrote is updated by `prepare`); see `prepare` for an operator's file.
- `Jail::Handle#throttle` (dummynet pipes for a jail) works next to the service: its main rule set calls
  `anchor "throttle/*"` before the service's anchor. In an operator's own file add that line by hand, above
  the service's `anchor` line; neither `edit_main_conf` nor the log messages cover it. Shaping together
  with a `Binat` is tested on real transfers.

## Uplink and host protection (options, all off by default)

- `protect_network`: `block in quick on <uplink> to <network>`, so a LAN host
  that routes the guest network to the hypervisor cannot reach guests without a
  forward; the forwards become `rdr pass` rules and keep working.
- `isolate_self` (with `isolate_host`): block `(self)`, every address of the
  host, instead of only the bridge's and the uplink's.
- `block_tap_frames` (default off): `ether block in quick on tap` in the main rule set (and in the
  service's own `pf.conf` text, which older texts are rewritten to). A broadcast frame from a guest
  reaches the host twice: through the bridge, where the rules apply, and as the original on the tap
  itself, where nothing else filters it; so a guest could reach any UDP service of the host and the
  limited broadcast around `guest_ports`, `isolate_host` and `drop_broadcast`. Only that copy meets
  pf's Ethernet hook on a tap; ARP, DHCP, guest to guest, NAT and forwards are unaffected. It hits
  every interface of the group `tap`, also those of other programs. An operator's own `pf.conf`
  is left alone, with a hint in the log.
- `drop_broadcast`: guests may not send to broadcast (`255.255.255.255`, the
  network's), IPv4 multicast (`224.0.0.0/4`) or IPv6 multicast, except DHCP
  requests. mDNS between guests stops working.

The kernel accepts these rules (live spec). `protect_network`, `Ingress` and `Binat` are
tested with real packets between vnet jails; the effect of the others on real traffic is not.

## The fixed rules

Written by the root side, never by the client: `nat on <uplink> from <network>
-> (<uplink>)` (`nat_out`); on the bridge, with `isolate_host`, pass to
`(<bridge>)` the `guest_ports` (and ICMP with `icmp_to_host`), block quick to
`(<bridge>)` and `(<uplink>)`; then pass in and out on the bridge.

`FreeBSD::PF.anchor_called?(anchor)` (new) tells whether the main rule set
calls an anchor, for programs that own one.

See [THREAT.md](THREAT.md).
