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
- `expose_errors` — let the message of *undeclared* exceptions through.
  By default the client sees `RemoteError("internal error")` plus the remote
  class name, so an exception message can never leak a secret by accident.

Argument and return types: `Bool`, integers, `String`, `Bytes`, their
nilable versions, records including `NVList::Serializable`, and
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
  load secrets through `open` directives (opened before the drop).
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

Code at the top level *before* `Sandbox.define` runs in every process.

> **Recommended pattern** (as in OpenBSD daemons): keep `main` minimal — no
> resources, it only supervises — and put the code that handles untrusted
> input into its own `process :frontend`.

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
`Privsep.on_trap { |event| … }` / `Privsep.on_peer_gone { |event| … }`.

## Wire format

One frame per `SOCK_SEQPACKET` record, host byte order (both ends are on the
same machine):

```text
version:u8  kind:u8  flags:u8  nfds:u8  id:u32  op:u32  len:u32 | nvlist payload[len]
```

`kind` is `HELLO`, `CALL`, `REPLY`, `ERROR`, `EVENT` or `CONTROL`. Descriptors
travel as `SCM_RIGHTS` on the first chunk of the record. FreeBSD splits a
record that does not fit the peer's buffer into chunks and marks only the last
one `MSG_EOR`; the sender holds a write lock until the whole record is out and
the receiver reassembles up to `max_frame`.

## What's here

- `privsep.cr` — entry point.
- `privsep/service.cr` — the `Privsep.service` macro.
- `privsep/edge.cr` — `Edge` (handshake, multiplexing, events, traps), `Dispatcher`.
- `privsep/wire.cr` — framing and fd passing over `SOCK_SEQPACKET`.
- `privsep/guard.cr` — `Limits`, `Guard`, `TokenBucket`.
- `privsep/codec.cr` — defensive nvlist payload codec.
- `privsep/supervisor.cr` — `Graph`: pre-runtime forking and supervision for `Sandbox.define`.
- `privsep/harden.cr`, `privsep/secret.cr` — hardening and secret memory.
- `privsep/runtime.cr`, `privsep/errors.cr`, `privsep/lib_privsep.cr` — state, errors, bindings.

See [`examples/privsep/kms.cr`](../../../examples/privsep/kms.cr) for a
complete frontend/kms program.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
