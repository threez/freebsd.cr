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
  `SIOCSIFRVNET`), bridge members (if_bridge's `BRDGADD` / `BRDGDEL` /
  `BRDGGIFS`), vxlan settings (`VXLAN_CMD_*`) and interface groups
  (`SIOCAIFGROUP` / `SIOCGIFGMEMB`, …).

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
`:tap`, `:tun`, `:lo`, `:gif`, `:vlan`, or another kind of
`Net::KNOWN_KINDS` (bridge tap tun epair lo vlan gif gre wg vxlan pfsync
ovpn openvpn lagg disc edsc stf enc me ipsec vmnet pflog). It loads the
driver's kernel module first, as ifconfig does, then applies the block's
settings. If a setting fails, the new interface is destroyed again.

The kind names the kernel module `if_<kind>` that gets loaded, so any
other kind raises `InvalidError` before anything is loaded. Pass
`unknown_kind: true` to create a cloner that is not in the list (a
third-party driver); never do that with a string from outside.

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
| `group "dmz"` / `remove_group "dmz"` | `group dmz` / `-group dmz` |
| `vxlan_id 108`, `vxlan_local …`, `vxlan_remote …` (see VXLAN) | `vxlanid …` |
| `member "tap0"` / `remove_member …` | `addm` / `deletem` (bridges) |
| `member "tap0", stp: true, edge: true, priority: 64, path_cost: 1000, max_addresses: 50` | `addm tap0 stp tap0 edge tap0 ifpriority tap0 64 ifpathcost tap0 1000 ifmaxaddr tap0 50` |
| `configure_member "tap0", learning: false` | `-learn tap0` (member already added) |
| `add_static_address "tap0", "02:00:00:aa:bb:01"` | `static tap0 02:00:00:aa:bb:01` |
| `delete_address "02:00:00:aa:bb:01"` | `deladdr 02:00:00:aa:bb:01` |
| `bridge_addresses` | `addr` (`Array(BridgeAddress)`: member, mac, static, sticky, vlan, expire) |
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

### VLAN filtering

FreeBSD 15 bridges can filter by VLAN, like a managed switch: each member
has an untagged VLAN (PVID) and a set of tagged VLANs.

```crystal
bridge = FreeBSD::Net.create(:bridge) do
  member "em0"
  member "tap0"
  vlan_filtering default_pvid: 1                  # ifconfig bridge0 vlanfilter defuntagged 1
  member_vlans "em0", tagged: [10, 20, 30]        # iftagged em0 10,20,30
  member_vlans "tap0", untagged: 10               # ifuntagged tap0 10
  up
end

bridge.bridge_vlan_filtering?                     # => true
bridge.bridge_member_vlans("em0")                 # BridgeMemberVlans(untagged, tagged, qinq, protocol)
bridge.configure_member_vlans("em0", add_tagged: 40..42, remove_tagged: [30])   # +iftagged / -iftagged
bridge.configure_member_vlans("em0", qinq: true, protocol: :dot1ad)             # qinq em0, ifvlanproto
bridge.configure_bridge_vlans(filtering: false)
```

VLAN ids are 1..4094 (0 clears the untagged VLAN); the kernel accepts
tagged sets only while filtering is on.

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

### Nexthop objects

Routes can point at a nexthop object instead of a gateway; changing the
object changes every route that uses it. Groups make weighted multipath
nexthops.

```crystal
FreeBSD::Net.add_nexthop("192.0.2.1", interface: "em0", id: 10)
FreeBSD::Net.add_nexthop("192.0.2.2", interface: "em0", id: 11)
FreeBSD::Net.add_nexthop_group({10 => 1, 11 => 3}, id: 20)
FreeBSD::Net.add_nexthop(blackhole: true, id: 30)
FreeBSD::Net.add_route("198.51.100.0/24", nexthop: 20)   # route.nexthop_id # => 20
FreeBSD::Net.nexthops                                    # the objects added from userland
FreeBSD::Net.nexthops(kernel: true, fib: 0)              # the kernel's own nexthops
FreeBSD::Net.delete_nexthop(30)
```

### FIBs

FreeBSD has `Net.fibs` routing tables (the `net.fibs` tunable, 1 by
default), numbered from 0. Every call takes `fib:`; processes pick a table
with setfib(1), jails with the `exec.fib` setting of jail(8). Interface
routes are added to FIB 0 only unless `net.add_addr_allfibs=1`.

## ARP and NDP

```crystal
FreeBSD::Net.neighbors                                    # arp -an and ndp -an
FreeBSD::Net.neighbors(family: :inet, interface: "em0")
FreeBSD::Net.neighbor?("192.0.2.1", "em0")                # => #<Neighbor 192.0.2.1 at 58:9c:fc:00:00:01 on em0>
FreeBSD::Net.add_neighbor("192.0.2.9", "02:00:00:00:00:09", "em0")              # arp -s (permanent)
FreeBSD::Net.add_neighbor("2001:db8::9", "02:00:00:00:00:09", "em0", proxy: true) # ndp -s … proxy
FreeBSD::Net.delete_neighbor("192.0.2.9", "em0")          # arp -d
```

A `Neighbor` has `address`, `mac` (nil while incomplete), `interface`,
`state` (`Reachable`, `Stale`, `Permanent`, …), `permanent?`, `proxy?` and
`router?`.

## Watching changes

`Net.monitor` subscribes to rtnetlink's multicast groups, like
`route monitor`: routes, ARP/NDP entries and nexthop objects as they are
added, changed and deleted.

```crystal
FreeBSD::Net.monitor(:routes, :neighbors) do |change, monitor|
  puts change                # "add 198.51.100.0/24 via 192.0.2.254 dev em0"
  change.route               # the Route, Neighbor or NexthopObject
  monitor.close if done?
end

monitor = FreeBSD::Net.monitor(:inet6_routes)
monitor.receive(5.seconds)   # one Change, or nil
```

Waiting does not block other fibers. `overflows` counts the times the
kernel dropped changes because they were not read in time.

## WireGuard

wg(4) tunnels are configured like `wg(8)` does, with nvlist ioctls
(`SIOCSWG` / `SIOCGWG`); `if_wg` is loaded on demand. Keys are
`WireGuard::Key` (base64 like `wg genkey`; `inspect` hides secret ones):

```crystal
key = FreeBSD::Net::WireGuard::Key.generate          # wg genkey
key.public_key                                       # wg pubkey (X25519, libcrypto)
psk = FreeBSD::Net::WireGuard::Key.generate_preshared # wg genpsk

wg = FreeBSD::Net.create(:wg) do
  name "wg0"
  private_key key
  listen_port 51820
  peer "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
    endpoint: "198.51.100.7:51820",       # IPv6 as "[2001:db8::7]:51820"; names resolve now
    allowed_ips: ["10.0.0.2/32", "fd00::2/128"],
    keepalive: 25,                        # persistent keepalive, seconds
    preshared_key: psk
  address "10.0.0.1/24"
  up
end
```

`wg.wireguard` reads the configuration (`wg show`) as a
`WireGuard::Config`: `public_key`, `private_key` (root only),
`listen_port`, `fwmark` and `peers`, each a `WireGuard::Peer` with
`endpoint`, `allowed_ips`, `persistent_keepalive`, `last_handshake`
(`connected?`), `rx_bytes` and `tx_bytes`. `config.to_conf` writes it in
`wg showconf` format.

Changes leave everything not mentioned as it is:

```crystal
wg.configure_wireguard do                 # wg set
  listen_port 51821
  peer other_key, allowed_ips: ["10.0.0.3/32"]                     # replaces its allowed IPs
  peer peer_key, allowed_ips: ["10.0.1.0/24"], replace_allowed_ips: false  # adds
  remove_peer old_key
  replace_peers                           # removes peers not declared here
end
wg.update { remove_peer old_key }         # the same directives work in update/create
wg.load_wireguard_config("/usr/local/etc/wireguard/wg0.conf")  # wg setconf
wg.load_wireguard_config(path, replace: false)                  # wg addconf
# A file with PrivateKey/PresharedKey must be mode 0600, owned by root or you, and not
# a symlink, else InvalidError (check_permissions: false skips the mode/owner check).
```

Configuration files are read by `WireGuard::Settings.parse` / `.load`:
`[Interface]` (`PrivateKey`, `ListenPort`, `FwMark`) and `[Peer]`
(`PublicKey`, `PresharedKey`, `AllowedIPs`, `Endpoint`,
`PersistentKeepalive`). wg-quick(8)'s `Address` and `MTU` are applied to
the interface; its `DNS`, `Table` and `PreUp`/`PostUp`/… hooks raise
`InvalidError` instead of being ignored. In a `create`/`update` block,
`wireguard_config path` does the same.

A wg interface's UDP socket stays in the network stack the interface was
created in. Created on the host and moved into a vnet jail, the jail's
only network is the tunnel, while its encrypted traffic leaves through the
host:

```crystal
tunnel = FreeBSD::Net.create(:wg)
FreeBSD::Jail.create "vpn" do
  path "/jails/vpn"
  loopback
  vnet_interface tunnel do
    private_key jail_key
    peer server_key, endpoint: "198.51.100.7:51820", allowed_ips: ["0.0.0.0/0"]
    address "10.0.0.2/24"
    up
  end
  route "default", interface: tunnel     # everything through the tunnel
end
```

## VXLAN

vxlan(4) carries a virtual Ethernet segment over UDP between hosts, for
jails and VMs on different machines. It is configured like the other
interface kinds, with `vxlan_*` directives (the `vxlan…` words of
ifconfig(8)); `if_vxlan` is loaded on demand. The driver's own
`VXLAN_CMD_*` ioctls (`SIOCSDRVSPEC` / `SIOCGDRVSPEC`) do the work.

```crystal
vx = FreeBSD::Net.create(:vxlan) do           # ifconfig vxlan create vxlanid 108 \
  vxlan_id 108                                #   vxlanlocal 192.0.2.1 vxlanremote 192.0.2.2
  vxlan_local "192.0.2.1"
  vxlan_remote "192.0.2.2"                    # unicast: one remote endpoint
  mtu 1450
  up
end

mc = FreeBSD::Net.create(:vxlan) do           # multicast: vxlangroup + vxlandev
  vxlan_id 42
  vxlan_local "192.0.2.1"
  vxlan_group "224.0.2.6"
  vxlan_dev "em0"
end
```

| Directive | ifconfig |
|---|---|
| `vxlan_id 108` (0..16777215) | `vxlanid` |
| `vxlan_local "192.0.2.1"` | `vxlanlocal` |
| `vxlan_remote "192.0.2.2"` / `vxlan_group "224.0.2.6"` | `vxlanremote` / `vxlangroup` |
| `vxlan_dev "em0"` | `vxlandev` |
| `vxlan_local_port 4789` / `vxlan_remote_port 4789` | `vxlanlocalport` / `vxlanremoteport` |
| `vxlan_port_range 49152, 65535` | source port range |
| `vxlan_ttl 64` | `vxlanttl` |
| `vxlan_learn true` | `vxlanlearn` / `-vxlanlearn` |
| `vxlan_timeout 1200`, `vxlan_max_addresses 2000` | `vxlantimeout`, `vxlanmaxaddr` |
| `vxlan_entry "02:00:00:00:00:09", "192.0.2.9"` / `remove_vxlan_entry mac` / `vxlan_flush` | static forwarding entries |

IPv4 and IPv6 both work; local and remote must be of the same family. The
default ports are the IANA port 4789 (`Vxlan::PORT`; `Vxlan::LEGACY_PORT`
is 8472, as Linux uses). Values are checked before the kernel sees them.

```crystal
vx.vxlan?                   # true for a vxlan(4) interface
config = vx.vxlan           # Vxlan::Config: vni, local, remote, local_port, remote_port,
                            #   device, ttl, learn?, entry_count, max_entries, timeout,
                            #   port_min, port_max, multicast?
vx.vxlan_add_entry("02:00:00:00:00:09", "192.0.2.9")
vx.vxlan_entries            # [Vxlan::Entry(mac, address, static?, expires)], from the
                            #   net.link.vxlan.N.ftable.dump sysctl (one page of entries)
vx.vxlan_remove_entry("02:00:00:00:00:09")
vx.vxlan_flush(all: true)   # learned entries; all: true drops static ones too
vx.update { down; vxlan_id 109; vxlan_remote "192.0.2.3"; up }
```

The kernel only changes the id, addresses, ports and device while the
interface is down (`BusyError` otherwise); a multicast `vxlan_dev` needs a
group address and a unicast tunnel must not have one (refused at `up`).
`up` opens the UDP socket in the network stack where it happens, so a
vxlan declared in a jail's `vnet_interface` block uses the jail's addresses
(`loopback` gives it 127.0.0.1); created and brought up on the host it uses
the host's, with only the encapsulated Ethernet reaching the jail.

Bridge a segment to local guests by adding the vxlan interface and the
tap/epair as members of one bridge:

```crystal
FreeBSD::Net.create(:bridge) { member vx; member "tap0"; up }
```

## Interface groups

Groups name sets of interfaces; pf rules (`on dmz`) and `ifconfig -g dmz`
address them as one. Every interface is in `all` and in a group named after
its driver (`vxlan`, `epair`, `lo`, …). Group names must not end in a digit.

```crystal
vx.add_group("tenant")                      # ifconfig vxlan0 group tenant
vx.groups                                   # => ["all", "vxlan", "tenant"]
vx.in_group?("tenant")
vx.remove_group("tenant")                   # ifconfig vxlan0 -group tenant
FreeBSD::Net.group_members("tenant")        # => ["vxlan0"]   (ifconfig -g tenant)
FreeBSD::Net.group_interfaces("tenant")     # the Interface objects
FreeBSD::Net.groups                         # every group with members
FreeBSD::Net.group?("tenant")               # false once the last member left

FreeBSD::Net.create(:bridge) { group "dmz", "tenant" }   # also in update / vnet_interface
bridge.update { remove_group "tenant" }
```

A group is created with its first member and disappears with its last (or
when that interface is destroyed). Adding needs root (`ExistsError` when
already a member); an unknown group or non-member raises `NotFoundError`.
Groups are per vnet: inside `Net.in_vnet` they are the jail's.

## pfsync

pfsync(4) synchronises the pf state table of a redundant firewall pair
(together with carp). `Net.create(:pfsync)` loads `pfsync` (and `pf`, which
it depends on) and configures `pfsync0`: the kernel creates that one
interface (the only one per vnet) when the module loads, and neither
`ifconfig pfsync create` nor `destroy` work on it (EINVAL), so `create`
returns the existing interface and a failed setting leaves it as it was.
Settings go through pfsync's nvlist ioctls (`SIOCSETPFSYNCNV` / `SIOCGETPFSYNCNV`):

```crystal
pfsync = FreeBSD::Net.create(:pfsync) do
  syncdev "em1"           # or an Interface; nil stops synchronising
  syncpeer "10.0.0.2"     # unicast (for example over ipsec's enc0); nil: the multicast group
  maxupd 128              # updates of a state before a packet is sent (0..255)
  defer true              # hold a new state's first packet until the peer acked
  pfsync_version 1400     # message format for a peer on an older release
  up
end

config = pfsync.pfsync    # ifconfig pfsync0
config.syncdev            # => "em1"
config.syncpeer           # => 10.0.0.2/32 (an IPAddress)
config.maxupdates, config.defer?, config.multicast?, config.version

pfsync.configure_pfsync { maxupd 64 }   # keeps the rest of the configuration
FreeBSD::Net::PfSync.stats              # net.pfsync.stats, no root needed
  .output_packets
FreeBSD::Net::PfSync.stats.received("upd_c")
```

**Security:** pfsync has no authentication or encryption of its own. Anyone
who can send to the sync group (the default is the multicast group
`224.0.0.240`, reachable by every host on the segment) can inject or
delete states in the firewall. Run it on a dedicated back-to-back link or
through IPsec (`syncpeer` over `enc0`), never on a shared network.

The kernel replaces the whole configuration on every request and ignores
a request that lacks `maxupdates`, `flags` or `version`, so changes are sent
on top of the current settings. It also ignores errors in the sync peer
and keeps the old peer when none is sent, so `syncpeer nil` goes back to
the group by sending 0.0.0.0. A sync peer is a host address; link-local
IPv6 zones are not set.

## OpenVPN DCO

ovpn(4) (`if_ovpn`) moves OpenVPN's data channel into the kernel. OpenVPN's
userland keeps the TLS control channel and hands the kernel the UDP socket,
the peers and their keys; this is the same interface `openvpn
--enable-dco` uses (nvlist requests over `SIOCSDRVSPEC` / `SIOCGDRVSPEC`,
`<net/if_ovpn.h>`), so a Crystal program can be the control plane, or
inspect an interface OpenVPN created. Everything needs root; `if_ovpn` is
loaded on demand and the clone matches any `ovpn*` name.

```crystal
include FreeBSD::Net

socket = UDPSocket.new
socket.bind("0.0.0.0", 1194)

iface = Net.create(:ovpn) { address "10.8.0.1/24" }   # ovpn0
dco = iface.ovpn                                      # Ovpn::Device
dco.ifmode(:point_to_point)                           # or :broadcast; only while down
dco.new_peer(1, socket, remote: "198.51.100.7:1194", vpn_ipv4: "10.8.0.2")
dco.new_key(1, key_id: 0, cipher: :aes_256_gcm,       # or "AES-256-GCM", :chacha20_poly1305, :none
  encrypt: Ovpn::KeyDirection.new(tx_key, tx_nonce_tail),   # 8 byte nonce tail
  decrypt: Ovpn::KeyDirection.new(rx_key, rx_nonce_tail))
dco.new_key(1, key_id: 1, cipher: :aes_256_gcm, encrypt: ..., decrypt: ...,
  slot: Ovpn::KeySlot::Secondary)                     # a rekey
dco.swap_keys(1)                                      # the secondary becomes primary
dco.keepalive(1, interval: 10, timeout: 60)           # ping, and drop the peer after silence
dco.start                                             # interface up, link up

dco.stats                      # data / control / lost counters in and out
dco.peer_stats                 # [PeerStats(peer_id, packets, bytes)]
dco.each_notification do |event|   # Notification: DelPeer (Requested/Timeout), RotateKey, Float
  puts "#{event.peer_id}: #{event.type} #{event.reason} #{event.address}"
end
dco.del_peer(1)
```

Quirks of the kernel interface: ports travel in network byte order inside
the nvlist (done for you); all peers of an interface share one UDP
socket, a second socket is `BusyError` while peers exist; a peer id is
`ExistsError` until deleted; `swap_keys` without a secondary key fails
(`ENOLINK`); notifications are polled (`pending` / `next_notification`),
the kernel keeps 32; `stats.tunnel_bytes.output` and `transport_bytes.output`
repeat the input counters (if_ovpn.c reads the received counter for both).
The library wipes the copies it makes while sending keys to the kernel
(the packed buffer, libnv's own nvlist copy, the temporary `Key#to_slice`
copy, the Base64 decode result and the `read_binary` copy of a reply), but
a `KeyDirection` / `WireGuard::Key` keeps its own copy of the key. Call
`KeyDirection#wipe`, `WireGuard::Key#wipe` and `WireGuard::Settings#wipe`
as soon as the keys are installed (wipe your own source buffers too: a
`Key` is a value and each copy needs its own `wipe`). Crystal Strings (a
config text, a base64 key, `to_base64`) cannot be wiped reliably:
`Settings.load` zeroes the file text it read, but the lines and values the
parser cut from it, and any String you passed in, stay on the heap until
the GC reuses them. Do not expect the process memory to be free of keys.
Key text is kept out of exception messages and `inspect`.

The cipher `none` (no encryption, no authentication) is refused unless
`new_key` gets `allow_none: true`, so a cipher name that comes from a
config file or a peer cannot silently turn the tunnel into plaintext.

## Jails

An interface can be moved into a vnet jail, where it disappears from the
host, and reclaimed later. This works together with `freebsd/jail`:

```crystal
require "freebsd/jail/all"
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

Span ports and static bridge address entries, media/capabilities,
vxlan hardware offload settings, wireless, carp, lagg, wg-quick's DNS,
routing rules and hooks, and watching interface and address changes.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
