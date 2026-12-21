# privsep: security notes

Part of the library-wide [threat model and review](../../../THREAT.md), which has the threat model, the shared controls (`SafeFS`, `AtomicFile`, fail-closed defaults) and the index of all findings. Usage is in the [README](README.md).

## Summary

5 findings: 4 fixed, 1 partly-fixed. Plus the risks of the wire, daemon and privileged-process controls added in 15.2 (SVC-1 to SVC-10, below).

| ID | Severity | Status | Finding |
|---|---|---|---|
| SBX-5 | medium | fixed | A malformed supervisor CONTROL frame kills the supervisor reader instead of trapping (fail open) |
| SBX-6 | medium | fixed | A peer that sends calls but never reads replies makes the server accumulate blocked fibers and buffers without bound |
| SBX-11 | low | partly-fixed | `Privsep::Secret` hygiene has gaps that contradict its stated guarantees |
| SBX-13 | low | fixed | Strings chosen by a child flow unsanitised into main's stderr and the audit record |
| SBX-15 | low | fixed | Descriptors received from a peer are closed only by finalizers (unconfirmed accumulation) |

## Also affected

Findings recorded under another module that touch this one:

- SBX-8 (low, partly-fixed): No inherited-fd sweep before `cap_enter`; `open` directive hands out full-rights fds by default (see [THREAT.md](../../../THREAT.md))

## Controls already in place

- src/freebsd/privsep/supervisor.cr:71 all pair sockets are created `SOCK_SEQPACKET|SOCK_CLOEXEC`. supervisor.cr:84-96 each child closes inherited process descriptors, drops every socket end that is not its own (`keep_only`) and detaches from the Casper helper registry (casper/helper.cr:152-158).
- src/freebsd/privsep/supervisor.cr:185-202 `fail!` pdkills every child and `_exit`s. Child process descriptors are non-daemon, so the kernel kills the children when main dies.
- src/freebsd/privsep/wire.cr:140 `MSG_CMSG_CLOEXEC` on received fds. wire.cr:98-99 control buffer sized for `max_fds`. wire.cr:158 `MSG_CTRUNC` is a trap. wire.cr:159, 163, 169, 172-180 continuation fds, EOF mid-record, oversize record, short header, wrong version, unknown kind, length field and nfds mismatches all raise `ProtocolError` and close the received fds. wire.cr:108-109 send-side limits. wire.cr:219 `MSG_NOSIGNAL`.
- src/freebsd/privsep/guard.cr:113-143 callee-side rate, in-flight and error-budget enforcement. guard.cr:51-54 limit validation.
- src/freebsd/privsep/edge.cr:281 first frame must be HELLO. edge.cr:295-302 HELLO checks peer name, wire version and API id. edge.cr:309 CALL to a non-serving side is a violation. edge.cr:349 reply to an unknown id is a violation. edge.cr:357, 373-374 EVENT/CONTROL/fds-on-control checks.
- src/freebsd/privsep/service.cr:225 undeclared handler exceptions cross the wire as "internal error" unless `expose_errors`. service.cr:111-117 `Secret` in an rpc signature is a compile error without `allow_secret`. service.cr:259, 262-271, 305-307, 359-361 fd counts in requests, replies and events are validated. service.cr:372-381 a returned fd is `dup`ed (CLOEXEC) and rights-limited before it is sent.
- src/freebsd/privsep/codec.cr:41-47 and nvlist/pull_parser.cr:247-253 decode converts every nvlist problem into `ProtocolError`. Types are checked before any libnv `get_*` call, which would `abort()` on a mismatch. nvlist/serialization.cr:70 narrow integers are converted with checked `T.new(UInt64)`.
- src/freebsd/privsep/runtime.cr:72-76 default trap action is `_exit(70)`. runtime.cr:83-91 `dup_fd` uses `F_DUPFD_CLOEXEC`.
- src/freebsd/privsep/harden.cr:22-31 `PROC_TRACE_CTL_DISABLE` plus `RLIMIT_CORE=0`, both raising on failure.
- src/freebsd/privsep/secret.cr:43-49 and 94-96 mmap'd region outside the GC heap, mlock, MADV_NOCORE, INHERIT_NONE, `explicit_bzero` on close. secret.cr:60 `Secret.new(bytes)` wipes its source. secret.cr:108-114 `inspect`/`to_s` print `[SECRET]`.

## Findings

### SBX-5 A malformed supervisor CONTROL frame kills the supervisor reader instead of trapping (fail open)
- Severity: medium
- Status: fixed
- Where: src/freebsd/privsep/supervisor.cr:146 (`TrapKind.from_value?(report.kind.to_i)`), src/freebsd/privsep/edge.cr:266-277 (`reader_loop` rescues only BudgetError, ProtocolError, IO::Error) and 375 (control handler is called inline from the reader)
- Class: privilege and sandboxing (supervision) / parsing untrusted input
- Attacker / precondition: a compromised child sends a CONTROL frame whose `kind` field is greater than Int32::MAX. `Codec.decode` accepts it (it is a UInt32), then `UInt32#to_i` raises `OverflowError` outside the decode `rescue`.
- Impact: the exception escapes `reader_loop`, the reader fiber for that edge dies, and nothing traps or closes the edge. Main stops reading from that child's supervision channel, so later EOF/trap reports from it are never seen. The privsep README (privsep/README.md:179-181) promises that "no payload can crash the receiver - at worst it trips a trap". Here the supervisor silently loses a child. This is not an exploit of the data plane, but it defeats the fail-closed design for the very process the supervisor should distrust most.
- Evidence: `handle_control` (edge.cr:372-376) calls the user-supplied handler without any rescue. `supervise_main`'s handler raises `ProtocolError` only for the unknown op.
- Fix: in `reader_loop` add `rescue ex : Exception` that traps `TrapKind::Violation` (and closes the edge). In supervisor.cr use `report.kind.to_i64` or `TrapKind.from_value?` after a range check.
- Control: `Edge#reader_loop` (privsep/edge.cr) has a final `rescue ex : Exception` that traps `TrapKind::Violation` ("reader failed: <class>") and closes the edge, so no exception in a frame/control handler silently ends the reader. The supervisor converts the report kind with `to_i64` (supervisor.cr), so a kind above Int32::MAX falls back to Violation instead of overflowing. Also: reply fibers now treat a send `IO::Error` (socket closed under them) as a shutdown instead of an unhandled fiber exception.
- Test: spec/privsep/sbx_hardening_spec.cr "traps (instead of silently losing the reader) when a control handler raises".
- Residual risk / behaviour change: a bug in a user event/control handler that raises a non-ProtocolError now traps (exit 70 under supervision) where it used to kill only that reader.

### SBX-6 A peer that sends calls but never reads replies makes the server accumulate blocked fibers and buffers without bound
- Severity: medium
- Status: fixed
- Where: src/freebsd/privsep/edge.cr:316-331 (`finish_call` runs before `@wire.send`, intentionally, per the comment at 317-320), src/freebsd/privsep/wire.cr:99 (`write_timeout = nil`), 121 and 196-234 (send waits for writability forever while holding `@wmutex`)
- Class: resource exhaustion
- Attacker / precondition: the (less trusted) client of a privsep edge (e.g. a compromised frontend talking to a privileged `kms` process), with default limits (`rate` off).
- Impact: the client stops reading its socket while still sending requests. The first reply blocks in `sendmsg` holding the write mutex. Each further call is admitted (in-flight slot already released), dispatched, and its reply fiber then parks on the mutex holding its reply payload (up to `max_frame`, 1 MiB). Memory and fiber count in the privileged server grow until it is OOM-killed. The error budget does not apply (replies are not errors), and the call `timeout` only bounds the caller side.
- Evidence: reasoned from the code above; not executed.
- Fix: count a call as in-flight until its reply is fully sent (move `finish_call` after the send) or cap queued replies per edge and trap `Budget` beyond it. Add a write deadline (poll with timeout) so a peer that does not drain for N seconds is trapped.
- Control: `Edge` counts replies that were dispatched but not yet written (`@unsent`, edge.cr). An honest caller holds a slot until it has read the reply, so at most `max_in_flight` can be unsent; above `2 * max_in_flight` the edge raises `BudgetError` ("peer does not read replies") which traps `TrapKind::Budget` and closes the socket, unblocking the parked senders. The existing in-flight release before send (needed to avoid tripping honest callers) is kept.
- Test: "traps a peer that sends calls but never reads the replies" (raw peer, paced calls with 512 KiB replies; asserts the Budget trap reason).
- Residual risk / behaviour change: no write deadline was added; one reply can stay blocked in `sendmsg` until the trap fires, bounded by the count above (at most 3 x max_in_flight fibers and replies held). The finding's "never trapped" case is closed.

### SBX-11 `Privsep::Secret` hygiene has gaps that contradict its stated guarantees
- Severity: low
- Status: partly-fixed
- Where: src/freebsd/privsep/secret.cr:47-49 (`mlock`, `madvise`, `minherit` results ignored, only `@locked` is kept), 66-70 (`Secret.read`), 126-128 (`Secret.new(pull)`); src/freebsd/privsep/wire.cr:88 (`@rbuf` never wiped), 182 (`@rbuf[...].dup`); privsep/codec.cr:27 (pack buffer freed without wipe)
- Class: network/crypto (key handling and zeroization)
- Attacker / precondition: memory disclosure (core dump, swap, a bug elsewhere) in a process holding a `Secret`; a fork of the process.
- Impact: (a) if `minherit(INHERIT_NONE)` fails, a later fork maps the secret into the child, and the code does not notice. Failing `mlock` is surfaced only by `locked?`. (b) The comment at 64-65 says `read` goes "straight into secret memory (no intermediate heap copy)". For reads under half the IO buffer size (`IO::Buffered#read`, buffered.cr in the Crystal stdlib) the bytes pass through the `File`'s GC-heap read buffer, which is never wiped. A 32-byte key read from a `File` always takes that path. (c) A secret sent through an `allow_secret` rpc leaves copies in the nvlist pack buffer, the frame buffer and the decoded `Bytes`; only the final `Secret` copy is wiped.
- Evidence: code as cited; the buffered-read behaviour was checked in the installed Crystal stdlib.
- Fix: check `minherit`/`madvise` results and raise (or expose `protected?`); read with `IO::FileDescriptor#unbuffered_read` or `read_buffering = false`; wipe `@rbuf`, the pack buffer and decoded `Bytes` for `allow_secret` rpcs; update the doc comment.
- Control: `Secret.new(size, require_lock: false)` (privsep/secret.cr) now checks `madvise(MADV_NOCORE)` and `minherit(INHERIT_NONE)` and, on failure, unmaps and raises (and raises on a failed `mlock` only with `require_lock: true`). `Secret.read` switches a buffered IO's `read_buffering` off for the read (restored after) so short reads do not pass through the File's heap buffer. For `allow_secret` rpcs the wire receive buffer is wiped after every frame, the send frame buffer after every send, and the nvlist pack buffer before it is freed (privsep/wire.cr, codec.cr).
  Update (15.2.0): `Privsep.wipe(bytes)` (privsep/runtime.cr, `explicit_bzero`, which the compiler cannot elide) now zeroes the remaining Bytes copies of a secret-carrying payload: the received frame payload (`.dup` in Wire#parse_frame) after the dispatch/reply send in the server fiber (also when dispatch raises) and after an event handler returns (privsep/edge.cr); the reply's outcome payload after it is sent (edge.cr); on the client the encoded request (`Codec.encode` result) after the call and the reply frame payload after decoding, and the encoded event payload after broadcast (privsep/service.cr). The wire receive/send buffers, the nvlist pack buffer and the decoded `Bytes` in `Secret.new(pull)` were already wiped. `Secret.read` keeps switching a buffered IO's read buffering off (reading via `LibC.read` on the descriptor was not done: `unbuffered_read` is private and a direct read would need its own event-loop handling for pipes/sockets).
- Test: spec/privsep/sbx_hardening_spec.cr "reads a Secret from a File without using the file's heap buffer" (content correct, buffering restored). The failure paths of madvise/minherit were not forced.; update (15.2.0): spec/privsep/sbx_hardening_spec.cr "Privsep.wipe zeroes a writable slice and leaves a read-only one", "privsep payload wiping wipes the received request payload after the dispatch"; existing "reads a Secret from a File without using the file's heap buffer".
- Residual risk / behaviour change (15.2.0): still unwipeable: Crystal Strings, bytes a File had already buffered before `Secret.read` (pass a fresh IO), libnv's internal unpacked nvlist (`nvlist_destroy` frees without zeroing), the nvlist Builder's own internal copy in `Codec.encode`, and payloads wiped only on the paths above (a payload on a dropped/trapped frame is not). `Wire#receive`'s payload slice is now zeroed after the call/event completes: a dispatcher or event handler must not keep the `payload` Bytes beyond the call (it was always documented as a copy for the call, but a handler holding it would now see zeros). Wiping applies to every frame, not only allow_secret rpcs.
### SBX-13 Strings chosen by a child flow unsanitised into main's stderr and the audit record
- Severity: low
- Status: fixed
- Where: src/freebsd/privsep/supervisor.cr:145-147 (`TrapReport` fields `process`, `peer`, `reason` decoded as is and used as the `TrapEvent`), 192 (`STDERR.puts "... #{event.process} reports #{what}..."`), src/freebsd/sandbox/define.cr:628 (`__r.text "privsep ... process=#{__event.process} peer=#{__event.peer}: #{__event.reason}"`)
- Class: parsing untrusted input (log injection) / authorization (attribution)
- Attacker / precondition: a compromised child (it has a control channel to main).
- Impact: a child can inject newlines or control characters into main's log, name another process in `process=` to misattribute the incident in the audit trail, or send up to 1 MiB of text per report. The report is only emitted once (main then exits), so the damage is to the forensic record.
- Evidence: no validation that `report.process` equals the edge's `peer` name, no escaping or length cap.
- Fix: ignore `report.process` and use the edge peer name; escape control characters (`inspect`) and truncate `reason` and `peer` to a short length before logging or auditing.
- Control: `Graph.supervise_main` (privsep/supervisor.cr) builds the `TrapEvent` from the edge the report arrived on (`edge.peer`), ignoring the `process` name the child claims, and passes `peer` and `reason` through `Graph.sanitize` (control characters replaced by `?`, invalid UTF-8 scrubbed, truncated to 64 / 256 characters with `...`) before they reach stderr and the audit text.
- Test: spec/privsep/sbx_hardening_spec.cr "sanitises a child's trap report before it reaches the log".
- Residual risk / behaviour change: the child can still choose the (sanitised, truncated) `peer` text; reports from a child are now attributed to that child's own name.

### SBX-15 Descriptors received from a peer are closed only by finalizers (unconfirmed accumulation)
- Severity: low
- Status: fixed
- Where: src/freebsd/privsep/service.cr:371 and 317 (`IO::FileDescriptor.new(handle: fds[i])` for request/event fds, closed only if GC finalizes the wrapper), service.cr:373-383 (the handler's returned `__result` is `dup`ed to `__out` but the original is never closed)
- Class: resource exhaustion
- Attacker / precondition: a client that repeatedly calls an rpc taking an `IO::FileDescriptor` argument (or an rpc returning an fd) with default limits (`rate` off).
- Impact: the fd stays open in the privileged server until the garbage collector runs. Whether GC runs often enough to keep up depends on allocation rate; if not, the process reaches RLIMIT_NOFILE and `accept`/`open` fail. I did not demonstrate it.
- Evidence: reading the generated dispatch code; no explicit `close`.
- Fix: close request fds explicitly in an `ensure` after the handler returns, and close `__result` after the `dup`.
- Control: generated rpc dispatch (privsep/service.cr) keeps the `IO::FileDescriptor` it builds for each fd argument and closes it in an `ensure` after the handler returns (also for event callbacks); an fd the handler returns is closed right after it was `dup`ed for the peer.
- Test: spec/privsep/sbx_hardening_spec.cr "closes descriptors it received, and the one a handler returned". Descriptor exhaustion under GC pressure itself was not reproduced.
- Residual risk / behaviour change: a handler that keeps a received fd beyond the call, or returns a cached descriptor it still uses, must `dup` it (documented in privsep/README.md).

## Wire, daemon and privileged-process controls (15.2)

The wire format is now libnv's own (one packed nvlist per message, reserved `_` keys, descriptors as nvlist descriptors); a standalone `Daemon` serves a service on a Unix socket; a `process` can opt out of capability mode with `sandbox false`. New controls:

- src/freebsd/privsep/wire.cr `Wire#receive` never allocates from a field of the peer: the buffer comes from `max_frame`; the 19-byte libnv header is checked (magic, version, flags, byte order, `descriptors <= max_fds`, size within `max_frame`) before more is read; exactly `size` bytes and the announced descriptors are read, nothing beyond. libnv's `nvlist_recv` is not used. The message is then unpacked by libnv (types, bounds, duplicate keys) and the reserved keys are checked against a per-kind table (no unknown `_` key, no missing or extra one).
- Descriptors: `descriptors` must equal the descriptors received and the top-level descriptor pairs, which must be numbered in order; descriptors attached to data, more or fewer than announced, EOF while waiting for them, and descriptors in nested nvlists are violations, and every received descriptor is closed first.
- src/freebsd/privsep/daemon.cr peer credentials (`LOCAL_PEERCRED`) are checked against `allow_uids`/`allow_gids` before an edge or handler exists; the socket directory is checked (root's or ours, not group/other writable, opened `O_NOFOLLOW`); `bindat`/`connectat` resolve only the bare name; stale sockets are removed only if they are sockets of root or ours that nobody answers on; only the daemon's own inode is removed on stop; one edge, guard and limits per client; a client's trap closes that client only.
- `Privsep::Allow` is narrow-only and fails closed when empty; a limit can never be widened through its API.
- Benign declared errors (`error X, benign: true`) are opt-in per error; undeclared exceptions always count against the budget.

### SVC-1 `sandbox false`: a graph process without capability mode
- Severity: medium (by design; a decision, not a defect)
- Status: documented
- Where: src/freebsd/sandbox/define.cr (`sandbox` directive, `__announce_unsandboxed`)
- Attacker / precondition: a compromised input parser that can reach the privileged process's API, or a bug in the privileged process.
- Impact: the process keeps global namespaces (files by path, exec, `/dev/*`, new sockets) and, without `user`, root. A compromise of it is a compromise of what it can reach; Capsicum no longer limits it.
- Control: Capsicum'd processes stay the default; `sandbox false` is explicit per process, prints a line on stderr at start, keeps `harden`, the inherited-descriptor sweep, `user`/`jail` and every edge guard (rate, in-flight, error budget, traps). Guidance in the README: narrow named operations only, validate inside the handler, keep untrusted-input parsing in another, sandboxed process.
- Test: spec/privsep/privileged_spec.cr (capmode false, announcement, sandboxed sibling unchanged).
- Residual risk: a privileged service is only as safe as its handler; nothing enforces what it does with its privileges.

### SVC-1b Restartable processes: a privileged spawner, and a crash loop is a decision
- Severity: medium (by design)
- Status: mitigated (the spawner enforces its own limits; the rest is documented)
- Where: src/freebsd/privsep/spawner.cr, src/freebsd/privsep/supervisor.cr (`register_restart`, `attach_restartable`, `restart_child`), src/freebsd/sandbox/define.cr (`restart:`, `run`)
- Attacker / precondition: (a) a compromised, request-parsing `restart:` process (the point of restarting it): fail-closed no longer applies to it, so it can be crashed and probed repeatedly; (b) a compromised main that talks to the spawner and ignores its own backoff.
- Impact: (a) every attempt costs one restart. (b) a spawner that starts processes with root's rights is a privileged helper next to a sandboxed main: without limits of its own, main could make it fork the declared processes in a loop or pile up copies.
- Control: `restart:` is opt-in per process (default `:never`, group stops); exponential `backoff:` in main; every end is reported to `Graph.on_exit` / STDERR; a restartable process may only have an edge to main; a trapped child is killed (`SIGKILL`) before it is reaped; a trap or EOF of an essential process still stops the whole group. The spawner runs no Crystal runtime, is forked before any pair or child exists (so it holds none of their descriptors), is hardened (no ptrace, no core), accepts one byte (an index into a table built before main did anything, checked against its size), never takes a name, path or argument from main, closes everything but descriptors 0 to 3 in the child, resets the signal mask, ends with main (EOF, and it is main's own process descriptor child), and if it dies main stops the group. It does not trust main's policy: it keeps its own process descriptor of every process it started and refuses a request while that process runs (one instance per entry), and refuses one that comes sooner than the entry's lower `backoff:` bound after the previous start (rate limit: at most one fork per entry per bound, whatever main does). The respawn is a re-exec: fresh ASLR, none of main's memory or descriptors.
- Test: spec/privsep/restart_spec.cr (crash, protocol violation, clean exit, sandboxed main, refusal of a restart while the process runs and before the backoff passed, no leftover process; as root: main unprivileged while the restarted process opens a root-only file and chroots).
- Residual risk: the spawner is a root process that lives as long as main. It does not know the instance the graph forked itself at start, so a compromised main can get one extra copy of a restartable process once (then the entry is occupied and refused until it ends); an extra copy is a process of the same declaration and sandbox, no new rights. Code before `Sandbox.define` runs again in the new image, as the start uid. A crash loop is slowed to one restart per lower `backoff:` bound, not stopped.

### SVC-2 Parser differential between the descriptor scan and libnv
- Severity: low
- Status: mitigated
- Where: src/freebsd/privsep/wire.cr `detach_descriptors`
- Impact: when a message carries descriptors, the receiver walks the top-level pairs itself to turn descriptor pairs into number pairs (libnv's `nvlist_unpack` cannot take descriptors). A mismatch between that walk and libnv's own parse could let a peer hide or invent a descriptor pair. The walk reads only inside the received buffer, is iterative with a depth limit of 32, rewrites one type byte per descriptor pair, and the result is parsed again by libnv; the number of descriptor pairs, their order and the descriptors received must all agree, otherwise it is a violation. A mismatch can therefore only produce a message libnv rejects or one with a different value in the peer's own argument.
- Residual risk: no fuzzing was done beyond the specs (nested descriptors, counts, truncation).

### SVC-3 Little-endian only
- Severity: info
- Status: documented
- Impact: messages with the big-endian flag are refused. A C client on a big-endian host cannot talk to a service. FreeBSD hosts running Crystal are little-endian.

### SVC-4 Daemon socket creation depends on the umask for its mode
- Severity: low
- Status: mitigated
- Where: src/freebsd/privsep/daemon.cr `bind_socket`
- Impact: the mode of a socket is set through the process umask around `bindat` (there is no `fchmod` on a socket before bind); in a multi-threaded program another thread creating a file in that instant gets the stricter umask, and one doing `umask` itself could widen the socket. The mode is checked after creation (`InsecureDirectoryError` and the socket is removed if it is not exactly the requested mode). Libraries here are built `-D without_mt` for forking.

### SVC-5 Peer identity is the uid at `connect` time
- Severity: low
- Status: documented
- Impact: `LOCAL_PEERCRED` reports the credentials the peer had when it connected; a client that connects as an allowed user and then `exec`s a setuid program, or hands the connected descriptor to another process, keeps the access. Allowed clients are trusted with that descriptor. The daemon's own handler must still treat arguments as untrusted.

### SVC-6 A daemon client can occupy a slot
- Severity: low
- Status: partly mitigated
- Impact: `max_clients` caps concurrent clients, so an allowed client that connects and idles can use slots up to the cap and starve others (no idle timeout, no per-uid cap). Per-client `Limits` bound each client's calls; connection count per uid is not limited.

### SVC-7 Benign errors are free
- Severity: low
- Status: documented
- Impact: a client can make a handler raise a benign declared error as often as the rate limit and `max_in_flight` allow without tripping the error budget. A service that does expensive work before refusing should mark nothing benign or set `rate`.

### SVC-8 Array and hash sizes
- Severity: low
- Status: mitigated
- Impact: a decoded `Array`/`Hash` is bounded by `max_frame` (the message is) and by `Codec::MAX_ITEMS` (65536), not by `Limits`; a record of many small nested items still costs memory proportional to the message. The cap is global rather than per edge.

### SVC-9 Operation names are attacker text
- Severity: info
- Status: mitigated
- Impact: `_op` and `_process` come from the peer and appear in logs and trap reasons; they are restricted to `[A-Za-z0-9_.-]`, at most 64 bytes, before any use (other values are a violation whose reason does not repeat them).

### SVC-10 Per-edge handlers: state per client, released on close
- Severity: low
- Status: mitigated
- Impact: a stateful service (a database session) needs one handler per client edge. A per-edge factory (`serves Api, with: ->(edge : Privsep::Edge) { ... }`, or the same proc given to `Daemon`) builds one handler per edge, and `Dispatcher#on_edge_closed` lets it roll back or release what the client held. The number of live handlers is the number of live edges: `max_clients` for a daemon (a client over the cap is refused before the factory runs), the declared edges for a graph, so a client cannot make the service allocate sessions without bound. A client that disconnects in the middle of an operation gets `on_edge_closed` while its call may still be running: a handler must make the hook idempotent and a late call after it must not take resources again (the SQLite service marks the session ended and refuses). `Edge#credentials` is the kernel's record taken at `connect` (see SVC-5); for a graph socket pair it is the creator's (main), so a graph peer is identified by `Edge#peer`, which the handshake checks against the declared name. A factory that raises drops that client (daemon) or stops the process at start (graph).
- Test: spec/privsep/per_edge_spec.cr (own state per edge, close and trap callbacks exactly once, no callback for an unstarted edge, daemon cap and slot reuse, graph fixture).
