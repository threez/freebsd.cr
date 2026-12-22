# FreeBSD::Netgraph

Build and inspect netgraph(4) graphs from Crystal: nodes, hooks and control
messages, plus Ethernet bridges (`ng_bridge`) with virtual interfaces
(`ng_eiface`) and NIC uplinks (`ng_ether`). Netgraph is FreeBSD's modular
alternative to if_bridge + tap/epair, and is used by jng(8) for vnet jails
and by vm-bhyve's netgraph switches.

```crystal
require "freebsd/netgraph/all"
```

> **Platform:** FreeBSD only (`FreeBSD::Netgraph::SUPPORTED`). Everything
> needs root. ng_socket.ko is loaded on first use; other node types load
> when a node of their type is created.

The module is built on **libnetgraph(3)**, which FreeBSD installs. It uses:

- `NgMkSockNode` to open the control socket;
- `NgSendMsg` / `NgAllocRecvMsg` for the generic messages (mkpeer,
  connect, name, rmhook, shutdown, list, show);
- `NgNameNode` to name nodes;
- `NgSendAsciiMsg` / `NgAllocRecvAsciiMsg` for node-specific messages in
  ngctl's text form.

The kernel parses and formats that text itself (ng_parse), so every node
type's messages work without mirroring its structs.

## Quick start

```crystal
require "freebsd/netgraph/all"

switch = FreeBSD::Netgraph::Bridge.create "vmswitch" do
  uplink "em0"          # bridge the NIC: its lower (wire) and upper (host) hooks
  eiface "jail0"        # a new virtual interface, renamed to jail0
  eiface                # another one, ngeth1
end

switch.eifaces          # => ["jail0", "ngeth1"]
switch.uplinks          # => ["em0"]
switch.free_link        # => "link4"
switch.links            # [Hook(name, peer_hook, peer), …]
switch.stats("link0")   # "{ recvOctets=… recvPackets=… … }"
switch.destroy          # eifaces removed, em0 restored
```

## Bridges

| Call | ngctl / ifconfig equivalent |
|---|---|
| `Bridge.create(name) { uplink "em0"; eiface "x" }` | `mkpeer bridge`, `name`, `msg setpersistent`, … |
| `Bridge.find(name)` | `ngctl show name:` |
| `Bridge.with(name) { \|bridge\| … }` | a bridge that is always destroyed afterwards |
| `bridge.add_eiface(name = nil)` / `remove_eiface(name)` | `mkpeer name: eiface linkN ether` (+ rename) |
| `bridge.attach("em0")` / `detach("em0")` | `connect name: em0: linkN lower` / `upper`, `msg em0: setpromisc 1`, `setautosrc 0` |
| `bridge.eifaces`, `uplinks`, `links`, `free_link` | `ngctl show name:` |
| `bridge.stats("link0")`, `reset` | `msg name: getstats 0`, `msg name: reset` |
| `bridge.destroy` | shutdown the eifaces and the bridge |

Bridges are made persistent (`setpersistent`), so they survive losing
their last hook. An eiface is a normal interface: configure it with
`freebsd/net`, which this module requires anyway:

```crystal
FreeBSD::Net.interface("jail0").update { address "192.0.2.1/24"; up }
```

`Netgraph.create_eiface(name = nil)` / `destroy_eiface(name)` handle
standalone eifaces, without a bridge.

## Eiface pairs: the netgraph epair

Netgraph has no epair node. Its equivalent is two eifaces whose `ether`
hooks are connected to each other, a virtual cable with no bridge in
between:

```crystal
host, jail_side = FreeBSD::Netgraph.eiface_pair({"web0", "web1"})   # names optional
FreeBSD::Netgraph.eiface_peer("web0")         # => "web1"
FreeBSD::Net.interface("web1").move_to(jail)  # one end into a vnet jail
FreeBSD::Netgraph.destroy_eiface_pair("web0") # both ends
```

An eiface is an ordinary Ethernet interface, so it can also be a member of
a classic if_bridge (`FreeBSD::Net.create(:bridge) { member "web0" }`).
That lets netgraph and if_bridge setups be mixed.

## Nodes, hooks and messages

```crystal
FreeBSD::Netgraph.nodes                        # every node (ngctl list)
node = FreeBSD::Netgraph.node("vmswitch:")     # or node?(…), exists?(…); "[1a]:" or "name:hook" paths
node.name; node.type; node.id; node.path       # path is "[id]:", stable across renames
node.hooks                                     # [Hook(name, peer_hook, peer NodeInfo), …]
node.peer("link0")                             # the node behind a hook

hub = FreeBSD::Netgraph.create("hub", "tmp", "a")   # mkpeer . hub tmp a
hub.name = "myhub"                                   # name
hub.mkpeer("hub", "b", "x")                          # mkpeer myhub: hub b x
hub.connect("c", "other:", "y")                      # connect myhub: other: c y
hub.rmhook("c")                                      # rmhook
hub.msg("getstats")                                  # msg myhub: … (text in, text out)
FreeBSD::Netgraph.release("tmp")                     # drop the control socket's hook
hub.shutdown                                         # shutdown
```

`FreeBSD::Netgraph.unquote` strips the quotes of a text reply such as
`"ngeth0"`. `Netgraph::Socket.new` opens a separate control socket. The
module keeps one per process, and messages on it are serialized.

## Data hooks

A `DataHook` is a socket node of this process with one hook into the
graph: packets sent on it enter the graph, packets the graph sends to it
can be received. Each data hook owns its socket node; `close` removes it.

```crystal
hook, echo = FreeBSD::Netgraph::DataHook.mkpeer("echo", "in")  # a new node on the hook
hook.send("hello")
hook.receive(1.second)            # => Bytes, or nil on timeout

FreeBSD::Netgraph::DataHook.connect("em0:", "orphans") do |tap|   # an existing node's hook
  tap.receive                     # frames nothing else claimed
end
```

Receiving waits without blocking other fibers.

## VLANs, NAT and kernel sockets

Typed wrappers for `ng_vlan`, `ng_nat` and `ng_ksocket` send their text
messages and parse the replies (`Netgraph.parse` turns any reply into
hashes, arrays and strings).

```crystal
vlan = FreeBSD::Netgraph::Vlan.on_interface("em0", name: "em0vlan")   # on em0's lower hook
vlan.add_eiface(10, "vlan10")       # an interface carrying VLAN 10
vlan.add_filter(20, "v20")          # or any existing hook
vlan.filters                        # => {"vlan10" => 10, "v20" => 20}
vlan.destroy                        # removes its eifaces too

nat = FreeBSD::Netgraph::Nat.attach("ipfw:", "60", hook: "out", name: "nat60")
nat.node.connect("in", "ipfw:", "61")
nat.alias_address = "192.0.2.1"
nat.mode = FreeBSD::Netgraph::Nat::Mode::SamePorts | FreeBSD::Netgraph::Nat::Mode::UnregisteredOnly
id = nat.redirect_port(:tcp, "10.0.0.5", 80, alias_port: 8080)
nat.redirects; nat.delete_redirect(id); nat.info

hook, sock = FreeBSD::Netgraph::KSocket.open(:inet, :dgram, :udp)
sock.bind("0.0.0.0", 5353)
sock.connect("192.0.2.53", 53)
hook.send(query); hook.receive(2.seconds)
sock.local_address                  # => {"192.0.2.10", 5353}
```

## With jails, pf and bhyve

- **vnet jails:** move an eiface into a jail with
  `FreeBSD::Net.interface("jail0").move_to(jail)`, as jng(8) does.
- **pf:** an eiface is an ordinary interface for pf
  (`block in on jail0 …`).
- **bhyve:** a guest's network interface attaches to a bridge link
  directly, with no tap:

```crystal
guest = FreeBSD::Bhyve.create "vm0" do
  memory "1G"
  uefi
  disk "/vm/vm0.img"
  network :netgraph, path: switch.path, peerhook: switch.free_link
end
```

The specs cover all three:

- the host pings the jail end of an eiface pair, a pf anchor on the host
  end blocks it, and flushing the anchor lets it through again;
- the host pings an eiface in a vnet jail across an ng_bridge;
- the host pings a jail whose eiface pair's host end is an if_bridge
  member;
- a UEFI guest's NIC shows up on a bridge link as bhyve's socket node.

## Errors

All errors are `FreeBSD::Netgraph::Error`, with `op` and `errno`:
`NotFoundError` (no such node, hook or path), `ExistsError` (the name or
hook is taken), `PermissionError` (not root), `InvalidError` (a bad name,
type, hook or message), and `SystemError` (anything else).

## Not covered

Typed wrappers for node types other than bridge, eiface, ether, vlan,
nat and ksocket; their messages work in text form through `Node#msg`.
`ng_ksocket`'s `accept` and socket options.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
