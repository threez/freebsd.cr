# services/pf: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md). The wrapped code has its own notes in [pf/THREAT.md](../../pf/THREAT.md).

## Threat

The client controls forwards of a hypervisor's guests. A forward that points at the host, at another network or at a service port exposes the host or redirects traffic; rule text sent by a client would be a way to load any firewall rule.

## Controls

- Default deny: without an anchor every command is `Denied("unconfigured")`.
- The wire carries typed values only (`Forward`: protocol, two numbers, an address). Rules are built by `Policy#definition` from the validated fields and the fixed rules of the policy; the address is parsed strictly (four decimal octets, no leading zeros) and printed from the checked text.
- The anchor name, interfaces and network are operator configuration, validated at construction (`PF.check_anchor!` rules, interface names, a network with no host bits).
- `max_forwards`, a reserved-port list with reasons, uniqueness per protocol, and an address check against the network, broadcast and gateway address.
- One transaction at a time (a lock); the anchor is replaced atomically (`PF.load`), so a failed load changes nothing.
- `prepare` writes the main rule set only when the file does not exist (a symlink counts as existing) and never changes an existing one unless the operator sets `edit_main_conf`; it reports whether the anchor is called. With it, only fixed anchor lines with the policy's own anchor name are added, the result is checked by `pfctl -n` before the file is replaced, and nothing of a client's request is involved.

- Per-tap source filters (`rules`): tap names and addresses are checked like forwards; the rules are fixed text of the service, only the tap and address vary. A guest cannot send from another address (ISSUES 27 a, b), and `if-bound` states keep it from riding another guest's state (c). Needs the bridge sysctls above; a tap without a rule is open unless `fail_closed`. Not tested on real bhyve taps.

- `block_tap_frames` closes the path where a guest's broadcast frame reaches the host as the bridge's extra copy on the tap, around the bridge rules (ISSUES 31): one fixed Ethernet rule in the main rule set. Off by default because it hits all taps; real bhyve taps untested here.
- Optional uplink and host protection (`protect_network`, `isolate_self`, `drop_broadcast`; ISSUES 29, T-24/T-25): fixed rule text derived from the policy only. `protect_network` is tested with real packets; the effect of the other two is untested.

- Jail rules (`apply`): `Ingress` and `Binat` are typed values; the rules are fixed text with only the checked address, protocol, ports and sources varying. The ports must lie inside a range the operator listed, the address inside the jail network (not network, broadcast or gateway), the external of a binat on the operator's list, sources are strict IPv4 addresses or networks (no names, no tables, no `!`), and the counts are bounded. Tested with real packets between vnet jails (spec/services/pf_traffic_root_spec.cr).

## Residual risks

### PFS-2 Ingress opens whatever the operator's port ranges cover
- Severity: medium
- Status: accepted
- Impact: a client that may call `apply` can open any port inside `ingress_ports` on any jail address, from anywhere (no sources means any). A jail that listens on an unexpected port is then reachable from the uplink; the policy is the only limit, and it does not know which jail is whose.
- Residual risk: keep `ingress_ports` to the ports the jails are meant to serve; the owner-to-address mapping is the caller's.

### PFS-3 A binat claims an address for a jail
- Severity: medium
- Status: accepted
- Impact: a mapping makes the jail send as, and receive for, the external address. A wrong entry on `binat_externals` (an address the host or another machine uses) would steal its traffic; the service does not check that the address is free or routed to the host.
- Residual risk: the list is operator configuration; the ARP or routing side is not managed.

### PFS-1 Host ports a client may forward are everything not reserved
- Severity: low
- Status: accepted
- Impact: the operator's `reserved_ports` must list every host service port the client must not shadow; ports not listed can be redirected to a guest.
