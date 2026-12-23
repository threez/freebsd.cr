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
- `prepare` writes the main rule set only when the file does not exist (a symlink counts as existing) and never changes an existing one; it reports whether the anchor is called.

- Per-tap source filters (`rules`): tap names and addresses are checked like forwards; the rules are fixed text of the service, only the tap and address vary. A guest cannot send from another address (ISSUES 27 a, b), and `if-bound` states keep it from riding another guest's state (c). Needs the bridge sysctls above; a tap without a rule is open unless `fail_closed`. Not tested on real bhyve taps.

- `block_tap_frames` closes the path where a guest's broadcast frame reaches the host as the bridge's extra copy on the tap, around the bridge rules (ISSUES 31): one fixed Ethernet rule in the main rule set. Off by default because it hits all taps; real bhyve taps untested here.
- Optional uplink and host protection (`protect_network`, `isolate_self`, `drop_broadcast`; ISSUES 29, T-24/T-25): fixed rule text derived from the policy only. Effect on real traffic untested.

## Residual risks

### PFS-1 Host ports a client may forward are everything not reserved
- Severity: low
- Status: accepted
- Impact: the operator's `reserved_ports` must list every host service port the client must not shadow; ports not listed can be redirected to a guest.
