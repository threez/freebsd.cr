# FreeBSD::Net

Create, configure and destroy network interfaces from Crystal: bridges,
taps, epairs, vlans and other cloned interfaces, their addresses and
bridge members, and moving interfaces into vnet jails.

```crystal
require "freebsd/net"
```

> **Platform:** FreeBSD only (`FreeBSD::Net::SUPPORTED`). Listing interfaces
> and addresses works for every user; changing them needs root.

FreeBSD installs no library for this: libifconfig is built into ifconfig(8)
and not installed. So the module talks to the kernel the way ifconfig does:

- **rtnetlink** (`NETLINK_ROUTE`, FreeBSD 14+) lists interfaces and
  addresses; creates and destroys cloned interfaces; sets up/down, MTU,
  MAC and description; and adds or removes addresses. Errors carry the
  kernel's own explanation.
- **ioctls** cover what netlink does not: renaming (`SIOCSIFNAME`), moving
  an interface into or out of a vnet jail (`SIOCSIFVNET` /
  `SIOCSIFRVNET`), and bridge members (if_bridge's `BRDGADD` / `BRDGDEL` /
  `BRDGGIFS`).

## Quick start

```crystal
require "freebsd/net"

tap = FreeBSD::Net.create(:tap) { up }       # ifconfig tap create up

bridge = FreeBSD::Net.create(:bridge) do      # ifconfig bridge create name vmswitch \
  name "vmswitch"                             #   description … addm tap0 inet 192.0.2.1/24 up
  description "VM switch"
  member tap
  address "192.0.2.1/24"
  up
end

bridge.members          # => ["tap0"]
bridge.addresses        # => [#<FreeBSD::Net::IPAddress 192.0.2.1/24>]
bridge.destroy
tap.destroy
```

## Creating interfaces

`Net.create(kind) { … }` creates a cloned interface of `kind`: `:bridge`,
`:tap`, `:tun`, `:lo`, `:gif`, `:vlan`, or anything else ifconfig can
create. It loads the driver's kernel module first, as ifconfig does, then
applies the block's settings. If a setting fails, the new interface is
destroyed again.

```crystal
vlan = FreeBSD::Net.create(:vlan, vlan: 42, parent: "em0") { up }
a, b = FreeBSD::Net.epair                     # epair0a / epair0b, a virtual cable
```

The kernel names a new interface after its kind (`bridge0`, `tap3`). The
`name` setting renames it afterwards, as `ifconfig … name …` does.

## Settings

The block of `Net.create` and `Interface#update` is evaluated against a
`Net::Spec`. A bad value raises `InvalidError` before anything changes.
The settings are applied in this order: name, MTU, MAC, description,
members, addresses, then up/down.

| Setting | ifconfig |
|---|---|
| `name "vmswitch"` | `name vmswitch` |
| `mtu 9000` | `mtu 9000` |
| `mac "02:00:00:00:00:01"` / `ether …` | `ether …` |
| `description "VM switch"` (`nil` clears) | `description …` |
| `address "192.0.2.1/24", "2001:db8::1/64"` | `inet … alias` / `inet6 …` |
| `remove_address "192.0.2.1/24"` | `-alias` |
| `member "tap0"` / `remove_member …` | `addm` / `deletem` (bridges) |
| `member "tap0", stp: true, edge: true, priority: 64, path_cost: 1000, max_addresses: 50` | `addm tap0 stp tap0 edge tap0 ifpriority tap0 64 ifpathcost tap0 1000 ifmaxaddr tap0 50` |
| `configure_member "tap0", learning: false` | `-learn tap0` (member already added) |
| `stp :rstp, priority: 4096, hello_time: 2, forward_delay: 15, max_age: 20, hold_count: 6` | `proto rstp priority 4096 hellotime 2 fwddelay 15 maxage 20 holdcnt 6` |
| `cache size: 2000, timeout: 1200` | `maxaddr 2000 timeout 1200` |
| `up` / `down` | `up` / `down` |

## Reading and changing interfaces

```crystal
FreeBSD::Net.interfaces                   # every interface, like ifconfig -l
iface = FreeBSD::Net.interface("em0")     # or interface?("em0") / exists?("em0")
iface.index; iface.flags; iface.up?; iface.running?; iface.carrier?
iface.mtu; iface.mac; iface.description
iface.kind                                # "em", "bridge", "epair", "tap", …
iface.addresses                           # IPv4 and IPv6, with prefixes
iface.vlan_id; iface.parent               # vlans (tag, parent name)

iface.up; iface.down
iface.mtu = 1500; iface.mac = "02:00:00:00:00:02"; iface.description = "uplink"
iface.add_address("198.51.100.1/24"); iface.remove_address("198.51.100.1/24")
iface.rename("uplink0")
iface.update { mtu 9000; up }
iface.reload                              # read again (follows renames by index)
iface.destroy                             # cloned interfaces only

bridge.members; bridge.add_member("tap1"); bridge.remove_member("tap1")
```

## Bridges: spanning tree and member settings

```crystal
bridge = FreeBSD::Net.create(:bridge) do
  member "em0", stp: true, path_cost: 20000
  member "tap0", stp: true, edge: true, priority: 64
  member "tap1", private_port: true, learning: false
  stp :rstp, priority: 4096
  cache size: 2000, timeout: 1200
  up
end

bridge.bridge_status        # BridgeStatus: protocol, priority, hello_time, forward_delay,
                            # max_age, hold_count, id, root_id, root_port, root_cost, cache
bridge.bridge_members       # [BridgeMember(name, flags, port, priority, path_cost,
                            #   stp_state, stp_role, addresses, max_addresses), …]
bridge.bridge_member("tap0").stp_state   # => FreeBSD::Net::StpState::Forwarding

bridge.configure_member("tap0", stp: false, path_cost: 0)   # 0: automatic path cost
bridge.configure_bridge(protocol: :stp, forward_delay: 10)
```

Member options: `stp`, `edge`, `autoedge`, `ptp`, `autoptp`, `learning`,
`discover`, `sticky`, `private_port`, `priority` (0..240 in steps of 16),
`path_cost` (0..200000000) and `max_addresses`. Flags that are not given
keep their value, as ifconfig's read-modify-write does. Values are checked
against bridgestp(4)'s limits before the kernel sees them:

| Bridge setting | Range |
|---|---|
| `priority` | 0..61440, in steps of 4096 |
| `hello_time` | 1..2 s |
| `forward_delay` | 4..30 s |
| `max_age` | 6..40 s |
| `hold_count` | 1..10 |

## Jails

An interface can be moved into a vnet jail, where it disappears from the
host, and reclaimed later. This works together with `freebsd/jail`:

```crystal
require "freebsd/jail"
require "freebsd/net"

host_side, jail_side = FreeBSD::Net.epair
jail = FreeBSD::Jail.create("web") { path "/jails/web"; vnet; persist }
jail_side.move_to(jail)                         # ifconfig epair0b vnet web
host_side.update { address "192.0.2.1/24"; up }
# … inside the jail, configure epair0b …
FreeBSD::Net.reclaim(jail_side.name, jail)      # ifconfig epair0b -vnet web
```

The same works for a bhyve guest's tap, e.g. a bridge with the uplink and
the guest's tap as members (`freebsd/bhyve`, `network "tap0"`).

## Errors

All errors are `FreeBSD::Net::Error`, with `op` (`"RTM_NEWLINK"`,
`"SIOCSIFNAME"`, …) and `errno`:

| Class | When |
|---|---|
| `NotFoundError` | no such interface, address or jail |
| `ExistsError` | the name or address exists |
| `PermissionError` | not root |
| `BusyError` | the interface is busy |
| `InvalidError` | a bad name or value (the DSL raises these first) |
| `SystemError` | anything else |

## Not covered

Bridge VLAN filtering, span ports and static address entries, interface
groups, media/capabilities, wireless, carp, lagg, and routes.
