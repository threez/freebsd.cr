# FreeBSD::Sandbox

`FreeBSD::Sandbox.define` is the recommended front door for sandboxing a
whole process: declare the user it drops to, the Casper resources it uses,
the ports it binds, and any resources it opens up front, all in one block.
It composes the lower-level building blocks — `FreeBSD::Privdrop`,
`FreeBSD::Capsicum`, `FreeBSD::Casper` — and runs them in the one mandatory
order, so callers don't have to memorise the pre-runtime / post-runtime /
privdrop / `cap_enter` sequence or wire up the helper-child guards by hand.

```crystal
require "freebsd/sandbox"
```

> **Platform:** FreeBSD primary, DragonFlyBSD best-effort. `FreeBSD::Sandbox::SUPPORTED`
> reports which. On other platforms the directives that touch Capsicum/Casper
> are compiled out.

## One-shot sandbox declaration — `FreeBSD::Sandbox.define`

The pieces below (helpers, services, privilege drop, `cap_enter`) each fire at a
different point in the process lifecycle and must run in one specific order:
pre-runtime `pdfork` helpers, then post-runtime resource setup, then the
privilege drop, then capability mode. Wiring that by hand is fiddly and easy to
get subtly wrong (a helper child that re-opens a Casper channel deadlocks).

```crystal
require "freebsd/sandbox"
require "freebsd/casper/net"
require "freebsd/casper/integrate/dns"
require "freebsd/casper/integrate/net"
require "http/client"

FreeBSD::Sandbox.define do
  user "nobody", chroot: "/var/empty"     # privilege drop target

  audit_helper                            # pre-runtime pdfork helper

  connect_dns "example.com", 80           # resolve + connect to this host only

  open("db", File, rights: [:read, :write, :fstat]) {         # opened as root
    File.open("/var/db/app.sqlite", "r+")
  }
  bind "listener", "0.0.0.0", 8080                            # privileged bind
end

# ---- everything below runs sandboxed (capability mode, dropped to nobody) ----

# Each open/bind directive generates a typed accessor named after it. A wrong
# name or wrong type is a compile error — no runtime cast.
db       = FreeBSD::Sandbox.db       # => File   (opened before the drop)
listener = FreeBSD::Sandbox.listener # => TCPServer

HTTP::Client.get("http://example.com/")  # policy-checked through the net helper
```

Phase order the macro emits:

| Phase | What runs |
| --- | --- |
| pre-runtime | `audit_helper` / `helper` pdfork helpers (before the Crystal runtime) |
| post-runtime | privileged `bind`, Casper services (`net`/`pwd`/`grp`/`sysctl`/`syslog`/`fileargs`), `tz_data`/`tls_context` priming, `open`/`directory`/`sqlite` blocks (as root) |
| rights | `cap_rights_limit` on `open`/`bind`/`directory`/`sqlite` fds declaring `rights:` (a `bind` with no `rights:` gets a known-good default listener set) |
| jail | `jail` directive: create (or join) a jail and move the process into it |
| harden | `Privsep.harden!` (`harden` directive; default in every `process`) |
| privdrop | `user` → groups → chroot → setgid → setuid → scrub |
| sandbox | `cap_enter` |
| edges | privsep graph only: wrap socket ends, start serving / supervising |

The whole post-runtime → sandbox sequence is wrapped in a single
`unless FreeBSD::Casper::Helper.is_helper` guard, so a `pdfork` helper child
never re-opens a Casper channel — the fix for the `cap_init`/`EDEADLK` deadlock,
written once instead of per service.

Every `bind` directive is emitted before any `net`/`connect_dns` directive,
**regardless of the order the caller wrote them in the block**: once a Casper
net policy is installed, `casper/integrate/net`'s `Socket#bind` override routes
*every* bind through `cap_bind`, and a `net`/`connect_dns` policy never grants
`Mode::Bind` — so a `bind` directive's own listener bind would be rejected if
it ran after policy installation.

### Directives

- `user name, chroot: nil, scrub_env: true` — drop to a passwd user.
- `user uid: u, gid: g, username: nil, chroot: nil, scrub_env: true` — by id.
- `audit_helper name = "audit"` — BSM audit via pre-runtime pdfork helper.
- `helper(name) { |server| ... }` — custom pre-runtime pdfork helper.
- `net(mode) { |b| ... }` — `system.net` policy. `mode` may be a `Mode`, a
  `Symbol`, or an array of either (`net([:name2addr, :connect_dns]) { … }`).
- `connect_dns host, ports` / `connect_dns({host => ports, …})` — shorthand
  for the "let me reach these hosts" `system.net` policy (resolve + connect).
  `ports` is an `Int`/`String` or array (`connect_dns "example.com", [80, 443]`).
- `pwd { |s| s.limit_users(...) }`, `grp { |s| s.limit_groups(...) }`, `sysctl { |s| s.limit({...}) }` — lookups. The block must narrow the service (default-deny): a service left unlimited raises at startup. Pass `unrestricted: true` (e.g. `pwd unrestricted: true`) to accept the whole user/group database or every sysctl (read and write).
- `close_inherited` / `close_inherited keep: [fd, ...]` / `close_inherited false` — on by
  default: right before `cap_enter`, close the descriptors the process inherited from its parent
  (non-close-on-exec fds above stderr that existed at process start, before the runtime or any
  helper ran), except those in `keep`. This library's own descriptors are created later and are
  never touched. `close_inherited false` keeps every inherited fd with its full rights inside the
  sandbox (see THREAT.md, SBX-8).
- `tz_data` — prime the local timezone (`/etc/localtime`) before cap_enter so
  `Time.local` keeps working in the sandbox. No arguments. Idempotent
  shorthand for `Sandbox.prime_tz_data!` — call that directly instead if
  priming needs to happen before some other pre-sandbox setup that itself
  must run before `Sandbox.define` starts (see below).
- `tls_context` — build one `OpenSSL::SSL::Context::Client` before cap_enter so
  its default CA verify paths (loaded from disk at construction time) are
  readable, then exposed via `Sandbox.tls_context` and
  `Sandbox.http_client_builder(timeout: ...)`. No arguments. Idempotent
  shorthand for `Sandbox.prime_tls_context!` — see below for why and when to
  call it standalone instead.
- `syslog ident, options, facility` — `system.syslog`.
- `fileargs paths, ...` — `system.fileargs`.
- `open(name, Type, rights: [...]?) { handle }` — open a resource as root;
  the block must return a `Type`, exposed as the typed accessor
  `Sandbox.<name> : Type`. With `rights:` the handle's fd is limited via
  `cap_rights_limit` before `cap_enter`; `Type` must then be fd-bearing
  (`IO::FileDescriptor` or `Socket`) or it is a compile error.
- `directory(name, path_or_paths, rights: [...]?, exact_rights: false)` —
  pre-open a directory fd (folders only) before `cap_enter` so files beneath
  it can be opened via `openat` from the sandbox. `path_or_paths` is a single
  path string or an array of them; the accessor `Sandbox.<name>` is a
  `Capsicum::Directory` (single) or `Array(Capsicum::Directory)` (array).
  Each handle is rights-limited (default `[:lookup, :read, :fstat]`). By
  default the rights `openat` and Crystal's IO machinery need are unioned in
  (`:lookup, :fcntl, :fstat, :seek`); pass `exact_rights: true` to apply
  exactly the listed rights (advanced — see `Capsicum::Directory.open`).
  Each handle is registered for transparent routing: `require
  "freebsd/capsicum/integrate/file"` routes `File.open`/`File.info?`/
  `File.exists?` beneath the base, and `freebsd/capsicum/integrate/dir`
  routes `Dir.children`/`Dir.entries`/`Dir.each_child`.
- `sqlite(name, path, rights: [...]?, exact_rights: false)` — pre-open the
  directory holding a SQLite database (`path`), register it, and install the
  `openat` VFS override so a WAL database reads and writes under `cap_enter`.
  The accessor `Sandbox.<name>` is the `Capsicum::Directory`. Rights default
  to `Capsicum::SQLITE_WAL_RIGHTS` (the full read+write WAL set). Requires
  `require "freebsd/capsicum/integrate/sqlite"` (and the `db`/`sqlite3`
  shards) in the program. Open the db by **absolute** path after the block.
- `bind name, host, port, rights: [...]?` — privileged `TCPServer`;
  `Sandbox.<name> : TCPServer`. The listener fd is rights-limited before
  `cap_enter`: `rights:` overrides, `rights: false` skips, and when omitted
  `DEFAULT_LISTENER_RIGHTS` (accept/event-loop plus read, write, shutdown, getpeername and setsockopt, because a socket returned by `accept` carries the listener's rights) is applied. A `rights:` list also decides what accepted connections may do.
  Always binds before any `net`/`connect_dns` policy is installed, no matter
  where `bind` appears in the block.

`rights:` elements may be `Symbol`s (`:accept`, `:read`, `:fstat`, …) or
`Capsicum::Capability::Right` constants, freely mixed in one array.

> Sockets returned by `accept(2)` inherit the listener's rights. A `bind`
> listener that should *serve* connections inside the sandbox (read and write
> them) needs `rights:` that include `:read`, `:write` (and typically
> `:getpeername`, `:setsockopt`, `:shutdown`, `:fstat`), not just the default
> accept set.

### Process graph directives (privilege separation)

Split the program into several sandboxed processes that talk over typed,
guarded edges — see [`freebsd/privsep`](../privsep/README.md) for the full
description:

- `process :name do … end` — a child process with its own directives
  (`user`, `open`, `bind`, `connect_dns`, …, plus `serves`/`talks_to`/`harden`),
  applied only to that process. Its resources are
  `FreeBSD::Sandbox::Processes::<Name>.<resource>`.
- `serves Api, with: Handler` — the `Privsep.service` API this process serves.
  `with: Handler, args: {…}` calls `Handler.new(**args)`;
  `with: -> { Handler.new(FreeBSD::Sandbox::Processes::Kms.keyfile) }` is a
  factory evaluated after the process's resources exist (and after
  `cap_enter`).
- `talks_to :peer, …, limits: {…}` — an edge to `peer`; generates the typed
  client `FreeBSD::Sandbox.<peer>`.
- `run { … }` — a process that runs code instead of serving an Api (a web
  server's accept loop). It runs after `bind`/`open`/`user`/`sandbox`; `serves`
  is optional then, and the process exits 0 when the block returns.
- `process :web, restart: :on_failure, backoff: 1.second..30.seconds do … end`
  — a *restartable* process: main keeps running when it dies or traps and starts
  it again (see below). Default `restart: :never`: any loss stops the group.
- `daemonize pidfile: "/var/run/x.pid", log: "/var/log/x.log"` (main only) —
  detach before anything else (see below).
- `harden` / `harden false` — disable ptrace attach and core dumps
  (`Privsep.harden!`). Default: on in every `process`, off in main.
- `jail name do … end` — give the process its own jail (see below).
- `sandbox false` — **do not call `cap_enter`** in this process. For a service
  that must `exec`, open `/dev/zfs` or create paths. It keeps the uid it
  started with unless `user` drops it (root under rc), prints
  `sandbox[name]: PRIVILEGED PROCESS: capability mode is OFF` on stderr, and
  still gets `harden`, the inherited-descriptor sweep and the edge guards.
  Default is `sandbox true`. See [`privsep/THREAT.md`](../privsep/THREAT.md)
  (SVC-1).

```crystal
FreeBSD::Sandbox.define do
  talks_to :kms

  process :kms do
    serves KMS, with: MyKMS
    user "_kms", chroot: "/var/empty"
    open("keyfile", File, rights: [:read, :fstat]) { File.open("/etc/kms.key") }
  end
end

FreeBSD::Sandbox.kms.sign("k1", data) # => Bytes
```

#### Restartable processes and `run`

```crystal
FreeBSD::Sandbox.define do
  user "_engine"                      # main may be sandboxed and unprivileged
  serves EngineApi, with: Engine

  process :web, restart: :on_failure, backoff: 1.second..30.seconds do
    talks_to :main                    # the web process calls main's API
    bind "http", Config.load.host, Config.load.port   # before `user`, as root
    user "_web", chroot: "/var/empty"
    run { Kemal.run }                 # code, not an Api
  end
end

FreeBSD::Privsep::Graph.on_exit { |event| log "#{event.process} ended, restart in #{event.restart_in}" }
```

- `restart: :on_failure` restarts after a non-zero exit, a signal or a trap;
  `:always` also after a clean exit. The delay doubles from the first to the
  second bound of `backoff:` and resets once the process ran longer than the
  upper bound. `Graph.on_exit` receives a `ChildExit` (status, trapped,
  `restart_in`, nil when it is not restarted).
- A restart **re-executes** the program, and a **privileged spawner** does the
  exec. A graph with a `restart:` process forks one small helper before
  anything else, while the program still has the rights it was started with
  (root under rc). It runs no Crystal runtime and understands one request, an
  index into a table fixed before main did anything; it makes the socketpair,
  `pdfork`s and `execve`s the executable with its original arguments and
  `FREEBSD_PRIVSEP_RESPAWN` set (the edge to main arrives as descriptor 3,
  everything else is closed) and hands main the process descriptor and its end
  of the edge. So main can be sandboxed and unprivileged, the respawned child
  can still `bind` low ports, `open` root-only files and `user`/`chroot`, and a
  compromised main can only restart the declared processes with the declared
  arguments. The spawner ends with main, and if it dies the group stops (fail
  closed). It does not trust main's policy: it refuses a restart while its
  previous instance of that process still runs and one that comes sooner than
  the lower `backoff:` bound after the last start. It shows as
  `<progname>: spawner` in `ps`.
- Code before `Sandbox.define` runs again in the new process, as the start
  uid: keep it free of side effects. The fresh image has fresh ASLR and none
  of main's state. Edges are re-created on every start: the client for the
  process (`FreeBSD::Sandbox.web`, if main `talks_to :web`) keeps working and
  raises `Privsep::PeerRestartingError` (a `PeerGoneError`) while the process
  is down; retry later. A child's client of main needs nothing: the new process
  connects afresh.
- A restartable process may `talks_to` (and be called by) processes that are not
  restartable. Those edges are made at runtime: on every start main creates a
  socket pair per peer and hands one end to the peer and one to the new
  process over their supervision channels. The peer keeps running when the old
  edge ends (its handler serves the new edge; `on_edge_closed` fires for the
  old one), the restartable process waits for all its edges before its `run`
  block (or `serves` loop) starts, and a client of it in another process is
  rebound to the new edge. Two restartable processes cannot talk to each other
  (checked when compiling). A protocol violation on such an edge closes it
  without stopping the group; the restartable side then exits and is started
  again.
- `bind` and every other directive take any Crystal expression: they run in the
  child, as root, before `user` and `cap_enter`, so a config file readable by
  root only works. Exceptions raised there end the process; with `restart:` it
  is started again after the backoff.
- Stdout and stderr of every graph process are those of main (inherited, also
  across restarts), so a daemonized main gives one log for the whole tree.
- `talks_to :main` works from any child (main `serves` the Api, per client edge
  with a `->(edge) { … }` factory if it needs per-client state).

#### `daemonize`

`daemonize pidfile:, log:` (string literals; main only) detaches the program
when it is started with `--daemonize` (`flag: "-D"` to rename it, `flag: nil` for
always): fork, `setsid`, `chdir /`, stdin from `/dev/null`, stdout/stderr to
the log (append), the pid to the pidfile. The flag is removed from `ARGV`. It
is the outermost frame, so the graph below it is the daemon's tree, it uses
libc only (the event loop must not start before the graph forks), and the
starting process returns only once the pidfile is written, so `service start`
cannot race `service status`. The pidfile is not removed on exit; let the rc
script do that.

With a graph, the macro adds a phase before everything else: a pre-runtime
`Crystal.main_user_code` frame that creates one socketpair per edge and
`pdfork`s every child (after any `audit_helper`/`helper`, which children
cannot reach). Each process then runs the phases below for its own
directives, and finally wires its edges after `cap_enter`.

## Jailing a process — `jail`

The `jail` directive (needs `require "freebsd/jail"`) moves a process into a
jail. It works in main and in every `process`, which gives each
privilege-separated process its own jail on top of its own uid and
capability sandbox:

```crystal
require "freebsd/sandbox"
require "freebsd/jail"

FreeBSD::Sandbox.define do
  talks_to :worker

  process :worker do
    serves WorkerApi, with: Worker
    open("spool", File) { File.open("/var/spool/app/in", "r") } # opened on the host
    jail "app-worker" do # the FreeBSD::Jail DSL
      path "/jails/worker"
      hostname "worker.local"
      ip4 :disable
      ip6 :disable
    end
    user "_worker" # resolved in the jail's /etc/passwd
  end
end
```

- `jail name do … end` creates the jail with an *owning* descriptor that the
  process keeps open. When the process exits, or the graph stops, the jail
  and anything left in it are removed. Naming an existing jail fails with
  `FreeBSD::Jail::ExistsError`.
- `jail name` without a block joins an existing jail and leaves it running.
- The process enters the jail after its `bind`/`open`/`directory`/`sqlite`
  resources and Casper services are set up on the host. File descriptors
  stay usable, and Casper helpers stay outside the jail. Hardening, the
  `user` drop (looked up inside the jail, `chroot:` relative to the jail
  root) and `cap_enter` follow.
- One `jail` per process. The process must be root, or in a jail with
  `children.max` > 0, to create a jail.

## Priming pre-sandbox state — `tz_data` / `tls_context`

Some stdlib/OpenSSL state is loaded from disk lazily, on first use, which
means it silently breaks the first time it's touched *after* `cap_enter`
rather than at a predictable point. Both directives above front-load that
state before the sandbox closes the filesystem off:

- **`tz_data`** forces `Time::Location.local` to read `/etc/localtime` once,
  memoized by the stdlib so every later `Time.local` — including from the
  sandboxed body — reuses it.
- **`tls_context`** builds one `OpenSSL::SSL::Context::Client`.
  `OpenSSL::SSL::Context::Client#initialize` always calls
  `set_default_verify_paths`, which reads the OS CA bundle from disk at
  construction time — there is no process-wide caching of that read inside
  OpenSSL/Crystal, so a context built after `cap_enter` can never load a
  trust store, and any handshake through it fails with "certificate verify
  failed". Capsicum's file-open patch doesn't help here either — it only
  intercepts `Crystal::System::File`, and libssl's CA-bundle read is C code
  that never goes through that layer.

Both are backed by standalone methods — `Sandbox.prime_tz_data!` and
`Sandbox.prime_tls_context!` — callable independent of any `Sandbox.define`
call, and idempotent, so priming standalone and then again via the directive
in the same program is always safe. Reach for the standalone form when other
pre-sandbox setup (e.g. constructing an HTTP client a route/controller graph
depends on) must run *before* `Sandbox.define` even starts, making the
directive itself too late:

```crystal
require "freebsd/sandbox"

FreeBSD::Sandbox.prime_tls_context!
FreeBSD::Sandbox.prime_tz_data!

# ... other pre-sandbox setup that needs the primed state ...

FreeBSD::Sandbox.define do
  # ...
end
```

### `Sandbox.http_client_builder` — shared TLS context for injectable HTTP clients

Several shards (`kms`, `txmail`, …) accept an injectable HTTP client
constructor — a `Proc(URI, Time::Span, HTTP::Client)` — as a `client_builder:`
argument. `Sandbox.http_client_builder(timeout:)` returns exactly that shape,
built from the one `tls_context` primed before `cap_enter`, so every
`HTTP::Client` those shards build reuses it instead of each constructing (and
re-reading the CA bundle for) its own:

```crystal
FreeBSD::Sandbox.define do
  tls_context
  # ...
end

kms_client = KMS::Client.new(
  url: ENV["KMS_URL"],
  client_builder: FreeBSD::Sandbox.http_client_builder(timeout: 5.seconds),
)
```

The builder only attaches the TLS context for `https://` URIs —
`HTTP::Client.new` raises `ArgumentError` if given a TLS context for a plain
`http://` one — so one builder serves either scheme (e.g. a dev `http://`
`KMS_URL` vs. a production `https://` one).

## What's here

- `src/freebsd/sandbox.cr` — the `FreeBSD::Sandbox` module entry point,
  requires `privdrop`, `capsicum`, `casper`, and this sub-library.
- `src/freebsd/sandbox/define.cr` — the `Sandbox.define` macro and the
  `tz_data`/`tls_context` priming API documented above.
- `src/freebsd/sandbox/builder.cr` — `PrivdropConfig`, the runtime struct that
  collects a `user` directive's drop target and performs it via
  `FreeBSD::Privdrop.drop` once every resource is open.

See [`freebsd/casper`](../casper/README.md) for the underlying services
(`net`, `pwd`, `grp`, `sysctl`, `syslog`, `fileargs`, custom helpers) that the
directives above wrap, and [`freebsd/capsicum`](../capsicum/README.md) for the
raw capability-mode primitives.

## Security

Threats considered, the controls in place and the review findings for this module: [THREAT.md](THREAT.md).
