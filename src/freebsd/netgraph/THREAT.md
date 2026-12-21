# netgraph: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

1 findings: 1 fixed.

| ID | Severity | Status | Finding |
|---|---|---|---|
| NET-4 | low | fixed | Netgraph reply handling trusts the next message on the control socket and has no wait bound |

## Also affected

Findings recorded under another module that touch this one:

- NET-1 (medium, fixed): Long-lived privileged sockets are created without CLOEXEC and leak into exec'd children (see [src/freebsd/net/THREAT.md](../net/THREAT.md))
- NET-9 (info, partly-fixed): Caller-controlled strings reach kernel module loading and netgraph paths without validation (see [src/freebsd/net/THREAT.md](../net/THREAT.md))

## Controls already in place

- src/freebsd/netgraph/node.cr:147-161 `check_path!` (non-empty, < NG_PATHSIZ, no NUL) and `fixed` (names < size, no NUL, no whitespace/`.`/`:`/`[`/`]`) guard every string put in a fixed-size C buffer; netgraph/node.cr:164-176 `strnlen`/`read_fixed` bound fixed-buffer reads.
- src/freebsd/netgraph/node.cr:90,75 text messages and node names are passed to libnetgraph as the argument of `"%s"`, never as the format string.
- src/freebsd/netgraph/node.cr:249-251 nodes are addressed by id (`[1a]:`), so a rename between lookup and use cannot redirect a message to another node.
- src/freebsd/netgraph/ascii.cr:161-173 `Netgraph.quote` escapes `"` and `\` and newline for string arguments; typed.cr:83,272 VLAN ids and IPv4 addresses validated (`Socket::IPAddress.valid_v4?` verified strict: rejects trailing text, newline, leading zeros) before interpolation into text messages; numeric arguments are typed `Int`.
- src/freebsd/netgraph/bridge.cr:218-220,125 `Netgraph.ether` checks the node type is `ether` and then uses its id path.
- src/freebsd/netgraph/data_hook.cr:123 receive buffer size is a bounded parameter (default 64 KiB); receive uses a read timeout, non-blocking fd.

## Findings

### NET-4 Netgraph reply handling trusts the next message on the control socket and has no wait bound
- Severity: low
- Status: fixed
- Where: src/freebsd/netgraph/node.cr:51-62 (`send` with `reply: true`), node.cr:93-109 (`ascii`), node.cr:188-194 (`nodes`), data_hook.cr:96, node.cr:265-277 (`hooks`)
- Class: memory safety (unchecked counts) / resource exhaustion (blocking forever)
- Attacker / precondition: another privileged netgraph user, or a node type that sends unsolicited messages to our socket node, or a node that does not answer a message flagged as expecting a reply. Needs root to use netgraph at all.
- Impact: (a) The reply to a request is taken as "the next message received": the token/cookie/command of the message header is never compared with the request. An unsolicited message with a short `arglen` is parsed as a `Nodeinfo`/node list: `nodes` (node.cr:189-192) uses `count` from the data to index `data.to_unsafe + 4 + index * size` and `hooks` (node.cr:270-275) uses `info.hooks`, without checking they fit in `data.size`, giving a heap over-read (up to 4G entries, crash or leak of heap bytes into node names). (b) `NgAllocRecvMsg`/`NgAllocRecvAsciiMsg` block with no timeout and the socket mutex held (`@lock.synchronize`), and the control socket is blocking, so `Node#msg(..., reply: true)` (the default) with a command that produces no reply (for example "setpersistent" as documented in node.cr:82-83) hangs the whole single-threaded runtime forever.
- Evidence: node.cr:46-63 never reads `header.token`, `typecookie` or `cmd` from the reply; node.cr:191-193 and 272-273 have no size check; no poll/timeout in node.cr.
- Fix: compare `header.token` with the token returned by `NgSendMsg` (it returns the token) and discard other messages; check `4 + count * size <= data.size` and `head + info.hooks * size <= data.size`; `poll(2)` the control fd with a timeout before the receive call.
- Control: `Socket#send(reply: true)` and `#ascii` keep the token `NgSendMsg`/`NgSendAsciiMsg` return and `receive_reply` discards any message whose `header.token` differs (netgraph/node.cr). Each wait uses `poll(2)` on the control fd bounded by `Socket#reply_timeout` (default 30 s, overall deadline); on expiry a `SystemError` with ETIMEDOUT is raised. The reply's `arglen` must lie inside the received length, and `Netgraph.nodes` / `Node#hooks` check that `count * size` fits the delivered bytes before indexing.
- Test: spec/netgraph/netgraph_root_spec.cr "gives up on a message that is never answered ..." (root only, not run here). The bounds checks have no unit spec (no seam to inject a short reply without the kernel).
- Residual risk / behaviour change: a command that never replies now raises after 30 s instead of hanging (the poll runs with the socket mutex held, as before). The ascii path still trusts libnetgraph's conversion.
