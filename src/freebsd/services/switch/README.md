# FreeBSD::Services::Switch

A bridge and the taps of the guests that belong to it, as a privsep service. A
root process (no `cap_enter`: kldload, sysctl writes and interface cloning
need rights a sandbox does not have) answers a small nvlist API, so the program
that manages guests never needs network rights itself. It wraps
`FreeBSD::Net` (bridge, tap, description), `FreeBSD::Kld` and
`FreeBSD::Sysctl`.

```crystal
require "freebsd/services/switch"

policy = FreeBSD::Services::Switch::Policy.new(
  bridge: "vmswitch", address: "10.77.0.1/24",
  description_prefix: "fbsd-hv:",            # a tap of guest "web" carries "fbsd-hv:web"
  owner: /[a-z][a-z0-9-]{0,30}/,             # valid guest names
  tap: /\Atap\d+\z/, max_taps: 64,
  modules: %w[vmm if_bridge if_tap nmdm],
  sysctls: {"net.inet.ip.forwarding" => 1, "net.link.tap.up_on_open" => 1})
server = FreeBSD::Services::Switch::Server.new(policy)
```

`Server.new` without a policy denies everything.

## API

| Command | Arguments | Returns | What it does |
| --- | --- | --- | --- |
| `prepare` | | `Bool` | Loads the modules, sets the sysctls, creates the bridge with its address, brings it up. True when the bridge was created |
| `tap` | `owner`, `current` | tap name | `current` when it exists and carries the owner's description (put on the bridge if it is not a member); otherwise a new tap with that description, a bridge member. A tap that fails to join the bridge is destroyed again |
| `destroy_tap` | `owner`, `tap` | | Destroys the tap only when it carries the owner's description; a missing tap is not an error; with `private_ports` its static bridge entry and neighbor entries go too |
| `epair` | `owner`, `current` | host side (`epairNa`) | Needs `max_epairs` > 0. `current` when it exists and carries the owner's description (put on the bridge if needed); otherwise a new epair, both sides tagged with the description and the bridge's MTU, the host side a bridge member (private port with `private_ports`). The jail side is the same name ending in `b` |
| `destroy_epair` | `owner`, `epair` | | Destroys the epair (both sides) only when the host side carries the owner's description; missing is not an error; bridge entries go too |
| `eiface` | `owner`, `current` | interface name | The netgraph equivalent: an `ng_eiface` on the policy's `ng_bridge` (made by `prepare`), tagged and with the bridge's MTU. Needs `max_eifaces` > 0. ng_bridge has no private ports or static entries, so `bind_tap` does not apply and guests on it can reach each other |
| `destroy_eiface` | `owner`, `eiface` | | Removes the eiface only when it carries the owner's description; missing is not an error |
| `bind_tap` | `owner`, `tap`, `mac`, `address` | | Needs `private_ports: true`. Ties the owner's tap (or epair host side; the jail side takes the MAC too, so bind before handing it over) to one MAC (static bridge entry on the tap) and one IPv4 address (permanent neighbor entry on the bridge); the tap is a private port. MAC: lower-cased, unicast, matches the policy's `mac` pattern (default `02:..`). Address: inside the bridge network, not its network, broadcast or own address. Denied when the tap is not the owner's, or the MAC is a static entry on another member or the address a permanent neighbor entry with another MAC (read from the live tables); what the kernel only learned (the guest's own entries, another guest's one frame, an incomplete ARP entry) is dropped and replaced; an earlier binding of that tap is replaced |
| `bridge_up` | | `Bool` | The bridge exists and is up |

Errors (benign: they do not spend the edge's error budget): `Denied(reason)`
(`unconfigured`, `not owned`), `Invalid(reason)` (`owner`, `tap`),
`LimitExceeded(limit)` (`taps`), `Failed(operation)` (details in the service's
log).

## Ownership

The interface **description** is the marker, like `freebsd.cr:managed` on ZFS.
The service creates, keeps and destroys only taps whose description is
`"#{description_prefix}#{owner}"`, so a client cannot destroy a host interface
or another guest's tap. `Services::Bhyve` uses the same rule (the same prefix)
to check that a guest's tap is its own. `max_taps` counts the taps that carry
any description with the prefix.

See [THREAT.md](THREAT.md).
