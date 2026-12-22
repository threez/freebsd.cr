# FreeBSD::Privsep

OpenBSD-style privilege separation for Crystal programs on FreeBSD: split a
program into several sandboxed processes that talk over a narrow, typed,
guarded protocol — the role OpenBSD's `imsg` plays, built on FreeBSD's
`nvlist`.

```crystal
require "freebsd/sandbox" # Sandbox.define (process graphs) — loads freebsd/privsep
require "freebsd/privsep" # services, edges, Secret, harden! on their own
```

> **Platform:** FreeBSD primary, DragonFlyBSD best-effort (no
> `PROC_TRACE_CTL` there). Process graphs fork with `pdfork(2)`, so build with
> `-D without_mt`, like everything else in this shard that forks.

## Why

Capsicum (`Sandbox.define`) limits what a compromised process can *do*. It
does nothing about what the process already *has*: a KMS key, a database
password, a session secret sitting in memory can still be exfiltrated through
any channel the process legitimately owns. The fix is to keep that state in a
different process and expose only operations on it (sign, not "give me the
key"), so a compromise of the part that parses untrusted input yields, at
worst, the ability to ask — rate limited, audited — never the secret itself.

## Declaring an API — `Privsep.service`

```crystal
FreeBSD::Privsep.service KMS do
  rpc sign(key_id : String, data : Bytes), returns: Bytes, timeout: 2.seconds
  rpc public_key(key_id : String), returns: Bytes
  rpc open_log(name : String), returns: IO::FileDescriptor, rights: [:write]
  rpc rotate
  event key_rotated(key_id : String)
  error KeyNotFound, key_id : String
end
```

One declaration generates:

| Generated | Purpose |
| --- | --- |
| `KMS::Client` | typed methods (`sign(key_id, data) : Bytes`), `on_key_rotated { \|id\| … }`, declared errors re-raised as their class |
| `KMS::Handler` | abstract class — subclass it, implement one method per `rpc`, call `emit_key_rotated(id)` to notify clients |
| `KMS::KeyNotFound` | exception class (`< Privsep::RemoteError`) with a `key_id` getter |
| `KMS::API_ID` | 64-bit hash of the declaration; both ends must agree (checked in the handshake) |

Directives:

- `rpc name(arg : Type, …), returns: Type` — `returns:` defaults to `Nil`.
  Options: `timeout:` (overrides the edge default), `rights:` (only with
  `returns: IO::FileDescriptor`: `cap_rights_limit` on the descriptor before
  it is sent; the rights Crystal IO needs — `fcntl`, `fstat`, `event` — are
  added unless `exact_rights: true`), `allow_secret: true` (see `Secret`).
- `event name(arg : Type, …)` — one-way notification, server → client.
- `error Name, field : Type, …` — typed error. Only its fields cross the wire.
  `error Name, …, benign: true` marks an *expected refusal* (allow-list
  denial, not found): answering it does not spend the peer's `error_budget` /
  `error_rate`. Undeclared exceptions ("internal error") and non-benign
  declared errors always count, and the rate / in-flight limits apply to
  every call, so a client cannot use benign errors to flood. The default is
  fail-closed: an error is benign only when you say so.
- `expose_errors` — let the message of *undeclared* exceptions through.
  By default the client sees `RemoteError("internal error")` plus the remote
  class name, so an exception message can never leak a secret by accident.

Argument and return types (see "Types" below): `Bool`, integers (signed too),
`Float64`, `String`, `Bytes`, enums, `Time`, `Array(T)`, `Tuple`, `Hash(String, T)`,
records including `Privsep::Fields`, their nilable versions, and
`IO::FileDescriptor` (passed as a real descriptor via `SCM_RIGHTS`; the
sender keeps its own copy). The receiving side owns a descriptor it is
given: one passed to a handler (or event callback) is closed when that
returns, and one a handler returns is closed after it was duplicated for the
peer. `dup` it (`LibC.fcntl(fd, F_DUPFD_CLOEXEC)`) to keep one.

> The return type goes in `returns:` because Crystal's parser does not accept
> `rpc sign(…) : Bytes` as a call argument.

```crystal
class MyKMS < KMS::Handler
  def sign(key_id : String, data : Bytes) : Bytes
    raise KMS::KeyNotFound.new(key_id: key_id) unless key_id == "k1"
    @key.use { |k| OpenSSL::HMAC.digest(:sha256, k, data) }
  end
  # …
end
```

### Namespaces

`Privsep.service` can be declared inside a module; the API is generated there
and the types of the signatures are written as the module sees them:

```crystal
module FreeBSD::Services::Archive
  record Entry, name : String, size : Int64 do
    include FreeBSD::Privsep::Fields
  end

  FreeBSD::Privsep.service Api do
    rpc list(dir : String), returns: Array(Entry)
  end
  # => FreeBSD::Services::Archive::Api::Client / ::Handler / ::API_ID
end
```

The macro does not resolve types (so a relative `Entry` works); it recognises
the descriptor type by its name `IO::FileDescriptor` and `Privsep::Secret`
by the suffix of the written name. Argument names may not start with `_`
(reserved keys of the wire format; a compile error).

### Types

| Type | On the wire |
| --- | --- |
| `Bool`, `Nil` | nvlist bool / null |
| `UInt8..UInt64` | number (checked on read: out of range is a trap) |
| `Int8..Int64` | number, two's complement in 64 bits (checked on read) |
| `Float64` | number holding the IEEE 754 bits (libnv has no floating point) |
| `String`, `Bytes` | string / binary (an empty `Bytes` is an empty nested nvlist: libnv has no zero-length binary) |
| enums | the member **name** as a string (an unknown name is a trap; names survive reordering, values are not part of the contract) |
| `Time` | nested nvlist `{sec: Int64 UTC epoch seconds, nsec: 0..999999999}` |
| `Array(T)`, `Tuple` | nested nvlist with keys `"0"`, `"1"`, … |
| `Hash(String, T)` | nested nvlist, one key per entry |
| records with `include FreeBSD::Privsep::Fields` (or `NVList::Serializable`, which has fewer types) | nested nvlist, one key per field |
| `T?` of all of these | the key or a null; `nil` is absent/null |
| `Privsep::NameList`, `NumberList` | a list of strings / numbers (for `limit` rpcs) |

Decoding is defensive: the type of each key is checked before libnv's getter
is called, numbers are range checked, and an array or hash has at most
`Codec::MAX_ITEMS` (65536) elements — and can never be larger than the
message, which is bounded by `max_frame`. Any failure is a trap. Encoding
more elements than the cap is an `ArgumentError` on the sender.

## Declaring the process graph — inside `Sandbox.define`

```crystal
FreeBSD::Sandbox.define do
  talks_to :frontend                     # main → frontend

  process :frontend do
    serves Frontend, with: FrontendHandler
    user "nobody", chroot: "/var/empty"
    bind "http", "0.0.0.0", 443, rights: [...]
    talks_to :kms, limits: {rate: 100, max_in_flight: 16}
  end

  process :kms do
    serves KMS, with: MyKMS
    user "_kms", chroot: "/var/empty"
    open("keyfile", File, rights: [:read, :fstat]) { File.open("/etc/kms.key") }
    connect_dns "kms.example", 443       # its own Casper services
    tls_context
  end
end

FreeBSD::Sandbox.frontend.serve           # main: typed client
```

- `process :name do … end` — a child process. Its block takes the ordinary
  `Sandbox.define` directives (`user`, `open`, `bind`, `directory`, `sqlite`,
  `net`, `connect_dns`, `pwd`, `tls_context`, …), applied **only to that
  process**, plus `serves`, `talks_to` and `harden`. Not allowed inside:
  `audit_helper`, `helper`, nested `process`.
- `serves Api, with: Handler` — the API this process serves (one per process).
  `Handler.new` is constructed **after** the process entered capability mode;
  load secrets through `open` directives (opened before the drop). A handler
  with constructor arguments: `with: Handler, args: {key: value}`
  (`Handler.new(**args)`), or a factory,
  `with: -> { Handler.new(FreeBSD::Sandbox::Processes::Kms.keyfile) }`,
  evaluated at the same point; the resources of the process's `open` /
  `directory` directives are reachable from it. A factory that takes the edge,
  `with: ->(edge : FreeBSD::Privsep::Edge) { Handler.new(edge) }`, is called
  **once per client edge** (see "One handler per client" below).
- `sandbox false` — see "Privileged processes" below.
- `talks_to :peer, …, limits: {…}` — an edge from this process to `peer`. It
  generates `FreeBSD::Sandbox.<peer>`, a typed client (`Api::Client`), in
  every process; calling it from a process without that edge raises
  `Privsep::NoEdgeError`. Edges are bidirectional sockets: if both sides
  declare `talks_to`, both can call each other.
- `harden` / `harden false` — see below. Default: on in children, off in main.
- `main` is the implicit root and supervisor. Resources opened inside a
  `process` block are reached as `FreeBSD::Sandbox::Processes::<Name>.<res>`
  (e.g. `FreeBSD::Sandbox::Processes::Kms.keyfile`).

What happens:

1. **Before the Crystal runtime starts**, main creates one
   `socketpair(AF_UNIX, SOCK_SEQPACKET)` per pair of processes that talk, plus
   main↔child for every child (the supervision channel), then `pdfork`s each
   child. Every process keeps only its own socket ends — a process cannot reach
   another it has no declared edge to. Children are titled `prog.<name>` in
   `ps`. Helpers declared with `audit_helper`/`helper` fork *first* and are not
   reachable from children.
2. Each process runs its own setup: resources, Casper services, `harden`,
   privilege drop, `cap_enter`.
3. Each process wraps its socket ends in edges and starts them. Children serve
   forever; main runs the program body.

Code at the top level *before* `Sandbox.define` runs in every process (and
again in a re-executed `restart:` process).

Children whose loss should not stop the group, children that only run code
(`run { }`), `daemonize` and `talks_to :main`: see the
[sandbox README](../sandbox/README.md#restartable-processes-and-run).

> **Recommended pattern** (as in OpenBSD daemons): keep `main` minimal — no
> resources, it only supervises — and put the code that handles untrusted
> input into its own `process :frontend`.

## One handler per client — per-edge state

A handler that keeps state for its client (a database session with an open
transaction, a login, a cursor) must not be shared between clients: with one
handler for all edges it cannot tell the callers apart. Give it a per-edge
factory instead; the factory receives the `Edge` the handler will serve:

```crystal
class Session < Db::Handler
  def initialize(@edge : FreeBSD::Privsep::Edge)
    @tx = nil
  end

  # the client's identity, as the kernel and the graph know it
  def who : String
    "#{@edge.peer} uid=#{@edge.credentials.try(&.uid)}"
  end

  # the client is gone (EOF, trap, close): release what it held
  protected def on_edge_closed(edge : FreeBSD::Privsep::Edge) : Nil
    @tx.try(&.rollback)
  end
end

# in a graph:
process :db do
  serves Db, with: ->(edge : FreeBSD::Privsep::Edge) { Session.new(edge) }
end

# as a daemon: one Session per accepted client
FreeBSD::Privsep::Daemon.run(Db, ->(edge : FreeBSD::Privsep::Edge) { Session.new(edge) },
  socket: "/var/run/db/db.sock", allow_uids: [0], max_clients: 16)
```

- **Which edge**: `Edge#peer` is the process name in a graph (`"main"`,
  `"frontend"`) or `"uid:<n>"` for a daemon client; `Edge#local` is this
  side's name. `Edge#credentials` is the kernel's record of the peer
  (`PeerCredentials`: uid, up to 16 groups, pid from `LOCAL_PEERCRED`); for a
  graph edge it belongs to the process that created the socket pair (main), so
  trust `peer`, not the credentials, there. Use it in a daemon to authorize per
  user.
- **Lifecycle**: `Dispatcher#on_edge_opened(edge)` runs when the edge starts
  being served, `#on_edge_closed(edge)` exactly once when it is gone (peer EOF
  or death, a trap, `close`), also while calls of that edge are still
  finishing. An edge that was never started does not call it; an exception in
  it is logged and swallowed. Both are `protected` hooks, default no-ops. A
  handler that is shared on purpose (the zero-argument factory, `with:
  Handler`) gets them for every edge it serves.
- The per-edge state is bounded by the number of edges: `max_clients` for a
  daemon (clients over it are refused before a handler is built), the declared
  edges for a graph. A call that is still running when its edge closes may
  finish; make state changes after a long wait re-check that the session is
  live.
- A zero-argument factory or `with: Handler` keeps working and still means one
  handler (shared by all edges in a graph, one per client in a daemon).

## Privileged processes — `sandbox false`

Capsicum'd processes are the default and the point of the design. Some
services cannot live in capability mode: they must `exec` a tool, open
`/dev/zfs`, create paths. For those a `process` can opt out:

```crystal
process :zfs do
  sandbox false                     # no cap_enter: global namespaces stay reachable
  harden                            # (default in children) no ptrace, no core dumps
  user "_zfsd"                      # optional: without it the process keeps its uid (root under rc)
  serves ZfsApi, with: ZfsHandler
  talks_to :main                    # edges and their limits work as usual
end
```

Everything else is unchanged: resources, Casper services, `harden`,
`close_inherited`, `user`, `jail`, the edge guards and traps. The process
writes `sandbox[zfs]: PRIVILEGED PROCESS: capability mode is OFF (uid 0
(root))` to stderr at start. It is the security-relevant choice of a graph:
a compromise of such a process is a compromise of everything it can reach, so
keep its API narrow (named operations, never "run this command"), validate
every argument inside the handler, and put the untrusted-input parsing in
another, sandboxed process. See [THREAT.md](THREAT.md).

## Standalone daemon — `Privsep::Daemon`

The same service can run outside a graph, as a daemon on a Unix socket:

```crystal
FreeBSD::Privsep::Daemon.run(KMS, -> { MyKMS.new },
  socket: "/var/run/kms/kms.sock", mode: 0o660,
  allow_uids: [0], allow_gids: [kms_gid],
  limits: FreeBSD::Privsep::Limits.new(rate: 100), max_clients: 16)

client = KMS::Client.connect("/var/run/kms/kms.sock", server_uid: 0)
```

- **Peers are checked first.** The uid and groups of the process that called
  `connect` (`LOCAL_PEERCRED`) must be in `allow_uids` / `allow_gids`; a peer
  that is not is closed before a byte is read from it (the file mode is a second
  layer). Neither list given is an `ArgumentError`.
- **The socket is made safely**: the directory (opened `O_NOFOLLOW`) must be
  owned by root or the daemon's user and not group/other writable (`/tmp` is
  refused); the socket is bound with `bindat(2)` (nothing resolved, nothing
  followed) with the requested mode (0600 default); a stale socket of ours or
  root's is replaced, a live one is `AlreadyRunningError`, a symlink or file is
  refused; on `stop` only the same inode is removed.
- **One edge per client**, each with its own `Limits`/`Guard` and its own
  handler (`factory` is called per client, with the client's `Edge` if it
  takes one; return one shared object to let `emit_…` reach every client). A client that breaks the protocol or exceeds a
  budget is trapped and logged — its connection closes; the daemon does not
  exit. At most `max_clients` at once.
- `Daemon.new(...).start` / `#stop` for embedding; `run` blocks and stops on
  SIGINT/SIGTERM.
- `Api::Client.connect(path, limits:, server_uid:)` is the client side;
  `server_uid` refuses a daemon running as someone else.

## Limits as casper services do them — `Privsep::Allow`

`Allow(T)` is an allow-list that can only be narrowed (`narrow!` intersects;
there is no way to add), starts `unrestricted`, and fails closed when empty.
The convention for a service's `limit` rpc: `rpc limit(names : NameList)`, a
per-connection `Allow`, `narrow!` in `limit` (a request that widens raises
`NotCapableError`, which the handler turns into a declared `benign` error),
`check!` before every operation on a named thing. Worked example in the
[`Allow` documentation](allow.cr).

## Talking to a service from C

The wire format is libnv's own (below), so a C program can use a service with
`nvlist_send(3)` / `nvlist_recv(3)` on a `SOCK_SEQPACKET` (or `SOCK_STREAM`)
Unix socket: send `{_kind: "hello", _process: <any name>, _api: 0, _wire: 2}`,
read the server's hello (`_api` is the `API_ID`), then call with
`{_kind: "call", _id: n, _op: "<rpc name>", <argument>: …}` and read
`{_kind: "reply", _id: n, value: …}` (or `_kind: "error"` with `code`,
`remote_class`, `message`). Descriptors are nvlist descriptors under the
argument's name, in declaration order. `spec/privsep/fixtures/interop_*.c` are
a working client and server.

## Defenses

Every edge enforces the protocol. Anything a well-behaved peer never does is
a **trap**:

| Trap | Examples |
| --- | --- |
| violation | malformed/oversize/truncated frame, wrong wire version, first frame not `HELLO`, peer claims another process name or serves another API (`API_ID` mismatch), `CALL` to a side that serves nothing, reply to an id never issued, unknown op/event, a payload that does not decode (missing key, wrong type, out-of-range number), descriptors on an op that takes none, `CONTROL` from a non-supervisor |
| budget | peer exceeded `rate`, `max_in_flight`, `error_budget`, `error_rate` |

Per-edge limits (`talks_to … limits: {…}`, see `Privsep::Limits`):

| Limit | Default | |
| --- | --- | --- |
| `max_frame` | 1 MiB | larger records are a violation |
| `max_fds` | 4 | per frame |
| `max_in_flight` | 64 | concurrent calls from the peer |
| `rate` / `burst` | off | calls per second (token bucket); the callee tolerates one extra burst of jitter |
| `error_budget` | 100 | handler errors caused by the peer, in total |
| `error_rate` | 10 | handler errors per second |
| `timeout` | 30 s | per call (rpc `timeout:` overrides) |

Both ends of an edge get the same limits. The honest side **self-throttles**
(waits for an in-flight slot or a rate token) so it never trips the peer's
guard; the guarded side can therefore treat any excess as hostile.

Fail closed, fail fast:

- A trap in a child is reported to main over the control channel; the child
  exits 70. Any peer EOF in a child exits it (69).
- Main, on a trap report, its own trap, or any child going away: logs to
  STDERR, writes a BSM audit record (`AUE::DetectionFinding`) when
  `audit_helper` is declared, `pdkill`s every child and exits 70 (trap) or 69
  (peer gone). Let rc.d / `daemon(8)` restart the program.
- When main exits for any reason its process descriptors close and the kernel
  kills every child.

Decoding is defensive throughout: `NVList::PullParser` checks each value's
type before reading it (libnv `abort()`s on a type mismatch), so no payload
can crash the receiver — at worst it trips a trap.

## Hardening

- **`Privsep.harden!`** (the `harden` directive): `procctl(PROC_TRACE_CTL_DISABLE)`
  — no `ptrace` attach, no core dumps, even from another process running as the
  same uid — and `RLIMIT_CORE = 0`. On by default in every child. This is
  aimed at a compromised sibling running as the same unprivileged user; root
  can still trace (the kernel lets `PRIV_DEBUG_DENIED` override it). Children
  that drop privileges with `user` are additionally protected by `P_SUGID`.
  `Privsep.trace_disabled?` reports the state.
- **`Privsep::Secret`** — memory for key material: its own `mmap`
  region outside the GC heap, `mlock`ed when permitted (`#locked?`),
  `MADV_NOCORE`, `INHERIT_NONE`, wiped with `explicit_bzero` on `#close`, and
  `#inspect`/`#to_s` print `[SECRET]`. Read bytes only inside `#use`. A
  `Secret` in an rpc signature is a compile error unless the rpc says
  `allow_secret: true`. On the wire the receive buffer, the frame's payload
  copy, the encoded request/reply and the nvlist pack buffer are zeroed after
  use (`Privsep.wipe`). Not wipeable: Crystal `String`s, bytes a `File` had
  buffered before `Secret.read` (pass a fresh IO), libnv's internal unpacked
  nvlist.

```crystal
key = FreeBSD::Privsep::Secret.read(File.open("/etc/kms.key"), 32)
mac = key.use { |k| OpenSSL::HMAC.digest(:sha256, k, data) }
```

## Lower level: edges on their own

`Privsep::Edge` works over any `SOCK_SEQPACKET` `UNIXSocket` pair without the
graph machinery, e.g. for tests or custom topologies:

```crystal
a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
FreeBSD::Privsep::Edge.new(b, peer: "main", local: "kms", dispatcher: MyKMS.new).start
kms = KMS::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "kms", local: "main").start)
kms.sign("k1", data)
```

Without a supervisor, a trap logs and `_exit(70)`s the process; override with
`Privsep.on_trap { |event| … }` / `Privsep.on_peer_gone { |event| … }`. These
apply to graph edges (and are what a graph child's supervisor installs: any
lost peer ends the process). An edge from `Daemon.connect` /
`Api::Client.connect` is outside that rule: the program opened it and can open
it again, so when the daemon goes away or breaks the protocol the edge is closed
(`Edge#on_close` runs, pending and later calls raise `PeerGoneError`) and the
process keeps running. Use `Edge#on_peer_gone` / `#on_trap` on the edge to
replace the log line.

A received descriptor is closed by privsep when the handler returns; a handler
that keeps one (a capture, a long-lived connection) must keep its own copy
(`Privsep.keep_fd(fd)`, a `dup(2)` with close-on-exec).

## Wire format

Version 2. Every message is **one packed libnv nvlist** — the format of
`nvlist_send(3)` — on a `SOCK_SEQPACKET` or `SOCK_STREAM` Unix socket:

```text
0x6c  version:u8=0  flags:u8=0  descriptors:u64  size:u64 | nvpairs[size]   (little endian)
```

followed, only when `descriptors > 0`, by a 1-byte message carrying the
descriptors in an `SCM_RIGHTS` control message (as libnv does). The old frame
header is now keys in a reserved top-level namespace (`_…`; the arguments use
their own keys):

| key | type | in | meaning |
| --- | --- | --- | --- |
| `_kind` | string | all | `hello`, `call`, `reply`, `error`, `event`, `control` |
| `_id` | number | call, reply, error | request id (1..2^32-1) |
| `_op` | string | call, event, control | rpc / event name (`[A-Za-z0-9_.-]`, at most 64 bytes) |
| `_process` | string | hello | sender's process name |
| `_api` | number | hello | 64-bit `API_ID` served (0: nothing) |
| `_wire` | number | hello | wire version, 2 |

A message must carry exactly the reserved keys of its kind and no other `_`
key. Replies carry the return value under `value`; errors carry the
`ErrorPayload` keys `code`, `remote_class`, `message`, `fields` (a packed
nvlist inside a binary).

**The receiver is bounded.** It does *not* use `nvlist_recv` (which allocates
what the header says). The buffer is sized from `max_frame` (limit of the whole
message), the 19-byte header is read and checked — magic, version, flags,
byte order, `descriptors <= max_fds`, `size` within `max_frame` — before another
byte is read; exactly `size` bytes and the announced descriptors are read and
nothing beyond. libnv then unpacks (and validates) the message: bad types,
bounds, duplicate keys are all traps. libnv sets no `MSG_EOR`, so the header
delimits messages; this side sets it on SEQPACKET and treats an early end of
record as a violation. FreeBSD splits a message that does not fit the peer's
buffer into chunks; the sender holds a write lock until the whole message is
out.

## What's here

- `privsep.cr` — entry point.
- `privsep/service.cr` — the `Privsep.service` macro.
- `privsep/edge.cr` — `Edge` (handshake, multiplexing, events, traps), `Dispatcher`.
- `privsep/wire.cr` — libnv messages and fd passing over Unix sockets.
- `privsep/daemon.cr` — `Daemon`: a service on a Unix socket.
- `privsep/peer.cr` — `PeerCredentials`, `Privsep.peer_credentials`.
- `privsep/allow.cr` — `Allow`, `NameList`, `NumberList`.
- `privsep/fields.cr` — `Fields`, the record codec.
- `privsep/guard.cr` — `Limits`, `Guard`, `TokenBucket`.
- `privsep/codec.cr` — defensive nvlist payload codec.
- `privsep/supervisor.cr` — `Graph`: pre-runtime forking and supervision for `Sandbox.define`.
- `privsep/harden.cr`, `privsep/secret.cr` — hardening and secret memory.
- `privsep/runtime.cr`, `privsep/errors.cr`, `privsep/lib_privsep.cr` — state, errors, bindings.

See [`examples/privsep/kms.cr`](../../../examples/privsep/kms.cr) for a
complete frontend/kms program.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).

## Generated types and restarts

For each rpc `foo` the `service` macro defines `Api::RpcFooRequest` and `Api::RpcFooResponse`
(events: `Api::RpcBarEvent`). The `Rpc` prefix keeps them from shadowing your own types
(an rpc `create` and your own `CreateRequest` do not clash).

After a protocol change a client refuses an old daemon with a trap
`peer serves API <hash>, expected <hash>`. When a deploy restarts daemon and client, stop the
daemon completely first: an `rc.d` `stop` can return while the old process is still shutting down.
