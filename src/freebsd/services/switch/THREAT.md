# services/switch: security notes

Part of the library-wide [threat model and review](../../../../THREAT.md). Usage is in the [README](README.md).

## Threat

The client is a less trusted process (a guest manager) that asks a root process to create taps and a bridge. A tap name or owner that reaches `ifconfig`-level operations could destroy a host interface, attach a guest to another guest's tap or fill the machine with interfaces.

## Controls

- Default deny: without a bridge every command is `Denied("unconfigured")`.
- Owner and tap names are validated as whole matches of the policy's patterns (and at most 64 / 15 bytes) before any interface is looked up; nothing from the client is used as a path, a command or a module name. Modules and sysctls are configured by the operator and checked as plain words.
- Ownership by description: `destroy_tap` and the "keep `current`" branch of `tap` act only on an interface of kind `tap` whose description is exactly the owner's. Anything else is `Denied("not owned")` or replaced by a new tap.
- `max_taps` bounds the interfaces the service creates (counted from the live system under a lock).
- A tap that cannot join the bridge is destroyed again; failures log their details and the client only sees `Failed(operation)`.
- Every request is serialised by one lock.
- Epairs and eifaces are owned the same way (kind, name pattern, exact description) and bounded by `max_epairs` / `max_eifaces`; a half-made epair or eiface is removed again. The netgraph path gives no isolation between guests (ng_bridge has no private ports), which is why `bind_tap` refuses it.
- With `private_ports` every tap is a private port, and `bind_tap` pins one MAC and one address per tap. Both are validated (unicast, pattern, inside the network, not the bridge's own address) and checked against the live tables (only bindings count: static bridge entries and permanent neighbor entries; learned entries are replaced, so a guest cannot block another's start with one frame), so one guest cannot claim another's MAC or address. Whether the bridge then drops spoofed frames also needs the pf per-tap rules of ISSUES 27; real bhyve taps are untested here.

## Residual risks

### SWI-1 The description is not a secret
- Severity: low
- Status: accepted
- Impact: anyone with root (or a process that can set interface descriptions) can tag an interface so that the service treats it as a guest's tap. That needs root already; the service never trusts the description for anything beyond the tap's own name.
