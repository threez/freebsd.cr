# FreeBSD::Net

Create, configure and destroy network interfaces from Crystal: bridges,
taps, epairs, vlans and other cloned interfaces, their addresses and
bridge members, routes (per FIB), moving interfaces into vnet jails and
configuring a vnet jail's network from the host.

```crystal
require "freebsd/net"
```

> **Platform:** FreeBSD only (`FreeBSD::Net::SUPPORTED`). Listing interfaces
> and addresses works for every user; changing them needs root.

FreeBSD installs no library for this: libifconfig is built into ifconfig(8)
and not installed. So the module talks to the kernel the way ifconfig does:

- **rtnetlink** (`NETLINK_ROUTE`, FreeBSD 14+) lists interfaces and
  addresses; creates and destroys cloned interfaces; sets up/down, MTU,
  MAC and description; adds or removes addresses; and lists, adds and
  deletes routes. Errors carry the kernel's own explanation.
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

## Routes

Routes go through rtnetlink too (`RTM_NEWROUTE` / `RTM_DELROUTE` /
`RTM_GETROUTE`), so route(8) is not needed. Reading works for everyone;
changing routes needs root.

```crystal
FreeBSD::Net.routes                         # netstat -rn (FIB 0)
FreeBSD::Net.routes(fib: 1, family: :inet6) # netstat -rn -F 1 -f inet6
FreeBSD::Net.routes(fib: :all)              # every FIB
FreeBSD::Net.default_route                  # => #<FreeBSD::Net::Route default via 192.0.2.1 dev em0>
FreeBSD::Net.route_to("198.51.100.7")       # route get 198.51.100.7 (longest match)
FreeBSD::Net.route?("10.0.0.0/8")           # exactly this prefix, or nil

FreeBSD::Net.add_route("default", "192.0.2.1")                    # route add default 192.0.2.1
FreeBSD::Net.add_route("10.0.0.0/8", "192.0.2.254", mtu: 1400)    # route add -net 10/8 … -mtu 1400
FreeBSD::Net.add_route("198.51.100.0/24", interface: "bridge0")   # route add … -interface bridge0
FreeBSD::Net.add_route("2001:db8:1::/48", "fe80::1%epair0a")      # link-local gateway with its interface
FreeBSD::Net.add_route("203.0.113.0/24", kind: :blackhole)        # route add … -blackhole (via lo0)
FreeBSD::Net.add_route("10.0.0.0/8", "192.0.2.253", replace: true) # route change
FreeBSD::Net.add_route("default", "192.0.2.2", append: true)       # another multipath path
FreeBSD::Net.set_default_route("192.0.2.1", fib: 1)               # add or replace the default
FreeBSD::Net.delete_route("10.0.0.0/8")                           # route delete
```

A `Route` has `destination` (an `IPAddress`), `gateway`, `interface`,
`fib`, `kind` (`Unicast`, `Blackhole`, `Prohibit` for reject routes),
`flags` (`RouteFlags`: `Static`, `Gateway`, `Host`, `Pinned`, …),
`protocol`, `mtu`, `weight`, `expires` and, for multipath routes,
`nexthops`. `add_route` returns the route as the kernel installed it.
Destinations are normalized like route(8) does (`10.1.2.3/8` is
`10.0.0.0/8`); `"default"` is `0.0.0.0/0`, or `::/0` with an IPv6
gateway.

`Net.add_routes` adds several routes all or nothing: if one fails, the
ones added before it are deleted again.

```crystal
FreeBSD::Net.add_routes(fib: 1) do
  default "192.0.2.1"                              # replaces an existing default
  route "10.0.0.0/8", via: "192.0.2.254"
  route "198.51.100.0/24", interface: "bridge0", fib: 0
  blackhole "203.0.113.0/24"
  reject "233.252.0.0/24"
end
```

### FIBs

FreeBSD has `Net.fibs` routing tables (the `net.fibs` tunable, 1 by
default), numbered from 0. Every call takes `fib:`; processes pick a table
with setfib(1), jails with the `exec.fib` setting of jail(8). Interface
routes are added to FIB 0 only unless `net.add_addr_allfibs=1`.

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
FreeBSD::Net.in_vnet(jail) do                   # jexec web ifconfig / route
  FreeBSD::Net.interface("lo0").update { address "127.0.0.1/8"; up }
  FreeBSD::Net.interface(jail_side.name).update { address "192.0.2.2/24"; up }
  FreeBSD::Net.set_default_route("192.0.2.1")
  FreeBSD::Net.routes                           # the jail's routing table
end
FreeBSD::Net.reclaim(jail_side.name, jail)      # ifconfig epair0b -vnet web
```

`Net.in_vnet(jail) { … }` (also `Handle#in_vnet`) runs every `Net` call
of the block in the jail's network stack: interfaces, addresses, bridges
and routes. A socket works in the vnet it was created in, so a short-lived
child enters the jail, opens a netlink and an ioctl socket there and hands
them back over a socket pair (`SCM_RIGHTS`); nothing is executed inside
the jail. `Net::Vnet.open(jail)` keeps them open for repeated `#use`.
Fibers spawned in the block run on the host. A jail without its own vnet
raises `InvalidError`.

Jail specs do all of this declaratively, right after the jail is created
(see [`freebsd/jail`](../jail/README.md)):

```crystal
FreeBSD::Jail.create "web" do
  path "/jails/web"
  loopback                        # lo0 up with 127.0.0.1/8 and ::1
  vnet_interface jail_side do     # implies vnet
    address "192.0.2.2/24"
    up
  end
  default_route "192.0.2.1"
  route "10.0.0.0/8", via: "192.0.2.254"
end
```

The same works for a bhyve guest's tap, e.g. a bridge with the uplink and
the guest's tap as members (`freebsd/bhyve`, `network "tap0"`).

## Errors

All errors are `FreeBSD::Net::Error`, with `op` (`"RTM_NEWLINK"`,
`"SIOCSIFNAME"`, …) and `errno`:

| Class | When |
|---|---|
| `NotFoundError` | no such interface, address, route or jail |
| `ExistsError` | the name, address or route exists |
| `PermissionError` | not root |
| `BusyError` | the interface is busy |
| `InvalidError` | a bad name or value (the DSL raises these first) |
| `SystemError` | anything else |

## Not covered

Bridge VLAN filtering, span ports and static address entries, interface
groups, media/capabilities, wireless, carp, lagg, nexthop objects
(`RTM_NEWNEXTHOP`), ARP/NDP entries, and watching route changes.
