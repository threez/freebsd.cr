require "socket"
require "http/client"
require "openssl"

module FreeBSD::Sandbox
  # Default Capsicum rights applied to a `bind` listener fd when the directive
  # gives no explicit `rights:`. `accept`/`listen` for the socket op,
  # `getsockname`/`getsockopt` for the address/option queries the stdlib makes,
  # `event` + `fcntl` for the kqueue registration and non-blocking flag
  # management of the fiber scheduler. **A socket returned by `accept` carries
  # the rights of the listener**, so the data-transfer rights an accepted
  # connection needs are in the set as well: `read`/`write` (`recv`/`send`),
  # `shutdown`, `getpeername` and `setsockopt` (`TCP_NODELAY`, keepalive).
  # Override per-directive with `rights: [...]` (which then also decides what
  # accepted connections may do), or skip limiting with `rights: false`.
  DEFAULT_LISTENER_RIGHTS = [
    :accept, :listen, :getsockname, :getsockopt, :event, :fcntl,
    :read, :write, :shutdown, :getpeername, :setsockopt,
  ] of Symbol | ::FreeBSD::Capsicum::Capability::Right

  # Shape shared by every shard (`kms`, `txmail`, …) that accepts an
  # injectable HTTP client constructor as a `client_builder:` argument, so a
  # `tls_context` directive's `.http_client_builder` can be passed straight
  # through. Declared unconditionally (not gated on the `tls_context`
  # directive being used) since shards reference this type in their own
  # constructor signatures whether or not a given program opts into the
  # directive.
  alias ClientBuilder = Proc(::URI, ::Time::Span, ::HTTP::Client)

  @@tls_context : ::OpenSSL::SSL::Context::Client? = nil

  # Builds one `OpenSSL::SSL::Context::Client` now, while the filesystem is
  # still reachable, and stores it for `.tls_context`/`.http_client_builder`.
  # Idempotent — a second call (e.g. from a `tls_context` directive inside a
  # later `Sandbox.define` block, after this was already called standalone
  # earlier in the program) is a no-op, so both entry points are always safe
  # to use together.
  #
  # Every `OpenSSL::SSL::Context::Client#initialize` calls
  # `set_default_verify_paths`, which reads the OS CA bundle from disk at
  # construction time — there is no process-wide caching of that read inside
  # OpenSSL/Crystal, so a context built *after* cap_enter can never load a
  # trust store and any handshake through it fails with "certificate verify
  # failed". Capsicum's file-open patch (`capsicum/integrate/file.cr`) cannot
  # help here either: it only intercepts `Crystal::System::File`, and libssl's
  # CA-bundle read is C code that never goes through that layer.
  #
  # Callable standalone, independent of any `Sandbox.define` call — needed by
  # programs whose other pre-sandbox setup (e.g. constructing an HTTP client
  # a route/controller graph depends on) must run *before* `Sandbox.define`
  # even starts, so `Sandbox.define`'s own `tls_context` directive would run
  # too late for them. Call this early instead, then use `.http_client_builder`
  # wherever needed, before ever reaching a `Sandbox.define` call (if any).
  def self.prime_tls_context! : Nil
    @@tls_context ||= ::OpenSSL::SSL::Context::Client.new
  end

  # The `OpenSSL::SSL::Context::Client` built by `.prime_tls_context!` (called
  # standalone, or via the `tls_context` directive inside `Sandbox.define`),
  # before cap_enter, so its CA verify paths were loaded while the filesystem
  # was still reachable. Raises if accessed before either has run.
  #
  # Prefer `.http_client_builder` over calling this directly — it wraps this
  # context in a `ClientBuilder` proc shaped for shards like `kms` and
  # `txmail` that accept an injectable builder.
  def self.tls_context : ::OpenSSL::SSL::Context::Client
    @@tls_context || raise "FreeBSD::Sandbox.tls_context accessed before .prime_tls_context! (or the tls_context directive) ran"
  end

  # A builder proc for shards/clients that accept an injectable
  # `Proc(URI, Time::Span, HTTP::Client)` — pass this straight through as
  # their `client_builder:` argument so every `HTTP::Client` they build
  # reuses the one `tls_context` primed before cap_enter, instead of each
  # constructing (and re-reading the CA bundle for) its own. Only applied for
  # "https" URIs — `HTTP::Client.new` raises `ArgumentError` if a TLS context
  # is given for a plain "http" one, so the primed context is passed only
  # when the scheme actually needs it, letting one builder serve either
  # scheme (e.g. a dev http:// KMS_URL vs. a production https:// one).
  #
  # Requires `.prime_tls_context!` (standalone, or via the `tls_context`
  # directive) to have run first.
  def self.http_client_builder(timeout : ::Time::Span) : ClientBuilder
    context = tls_context
    ->(uri : ::URI, t : ::Time::Span) {
      client = uri.scheme == "https" ? ::HTTP::Client.new(uri, tls: context) : ::HTTP::Client.new(uri)
      client.connect_timeout = t
      client.read_timeout = t
      client
    }
  end

  # Declare and enter a sandbox in one place. The block contains *directives*
  # (plain calls) describing the process; the macro emits them in the one
  # mandatory order and the program body that follows runs sandboxed.
  #
  # Phase order emitted:
  #
  # 1. **pre-runtime** — `audit_helper` / `helper` pdfork helpers (each injects
  #    its own `Crystal.main_user_code` override, so they fork before the
  #    Crystal runtime regardless of where they appear in the block).
  # 2. **post-runtime** — the rest runs once, guarded by
  #    `unless FreeBSD::Casper::Helper.is_helper` so a helper child never
  #    re-opens a Casper channel (the `cap_init` / `EDEADLK` trap):
  #    a. `bind(name, host, port)` — open a privileged listener as root, store
  #       it. Always emitted before step (b), **regardless of the order the
  #       caller wrote directives in the block**: once a `net`/`connect_dns`
  #       policy is installed, `casper/integrate/net`'s `Socket#bind` override
  #       routes *every* bind (including a `bind` directive's own listener
  #       bind, via plain `Socket#bind`) through `cap_bind` — and a
  #       `net`/`connect_dns` policy never grants `Mode::Bind`, so that bind
  #       would be rejected with `cap_bind: Capabilities insufficient`. Moving
  #       every `bind` ahead of Casper service installation avoids this
  #       unconditionally.
  #    b. Casper services: `net`, `pwd`, `grp`, `sysctl`, `syslog`, `fileargs`.
  #    c. `open(name, Type) { handle }` — run the block as root, store the handle.
  #       `directory(name, path_or_paths)` — pre-open directory fd(s) for openat.
  #    d. `jail(name) { … }` — create (or, without a block, join) a jail and
  #       move the process into it; resources opened above stay usable.
  #    e. `user(...)` — privilege drop (groups → chroot → setgid → setuid → scrub).
  #    f. `FreeBSD::Capsicum.sandbox!` — enter capability mode.
  #
  # Each `open`/`bind` directive generates a **typed accessor** named after it:
  # `open("db", File) { File.open(...) }` makes `FreeBSD::Sandbox.db : File` available
  # in the sandboxed body. The accessor carries the handle's real static type
  # (no boxing, no runtime cast), so a wrong name or wrong type is a compile
  # error. Names must be valid Crystal method identifiers.
  #
  # Supported directives:
  #
  # - `user name, chroot: nil, scrub_env: true` — drop to a passwd user.
  # - `user uid: u, gid: g, username: nil, chroot: nil, scrub_env: true` — by id.
  # - `audit_helper name = "audit"` — BSM audit via pre-runtime pdfork helper.
  # - `helper(name) { |server| ... }` — custom pre-runtime pdfork helper.
  # - `net(mode) { |b| ... }` — `system.net` policy. `mode` may be a `Mode`, a
  #   `Symbol`, or an array of either (`net([:name2addr, :connect_dns]) { … }`).
  # - `connect_dns host, ports` / `connect_dns({host => ports, …})` — shorthand
  #   for the "let me reach these hosts" `system.net` policy (resolve + connect).
  #   `ports` is an `Int`/`String` or array (`connect_dns "example.com", [80, 443]`).
  # - `pwd { |s| ... }`, `grp { |s| ... }`, `sysctl { |s| ... }` — lookups.
  # - `tz_data` — prime the local timezone (`/etc/localtime`) before cap_enter so
  #   `Time.local` keeps working in the sandbox. No arguments. Idempotent
  #   shorthand for `Sandbox.prime_tz_data!` — call that directly instead if
  #   priming needs to happen before some other pre-sandbox setup that itself
  #   must run before `Sandbox.define` starts (see `.prime_tls_context!`'s doc
  #   comment for why that ordering need can arise).
  # - `tls_context` — build one `OpenSSL::SSL::Context::Client` before cap_enter
  #   so its default CA verify paths (loaded from disk at construction time) are
  #   readable, then exposed via `Sandbox.tls_context` and
  #   `Sandbox.http_client_builder(timeout: ...)`. No arguments. Idempotent
  #   shorthand for `Sandbox.prime_tls_context!` — see that method's doc
  #   comment for why and when to call it standalone instead.
  # - `syslog ident, options, facility` — `system.syslog`.
  # - `fileargs paths, ...` — `system.fileargs`.
  # - `open(name, Type, rights: [...]?) { handle }` — open a resource as root;
  #   the block must return a `Type`, exposed as the typed accessor
  #   `Sandbox.<name> : Type`. With `rights:` the handle's fd is limited via
  #   `cap_rights_limit` before `cap_enter`; `Type` must then be fd-bearing
  #   (`IO::FileDescriptor` or `Socket`) or it is a compile error.
  # - `directory(name, path_or_paths, rights: [...]?, exact_rights: false)` —
  #   pre-open a directory fd (folders only) before `cap_enter` so files beneath
  #   it can be opened via `openat` from the sandbox. `path_or_paths` is a single
  #   path string or an array of them; the accessor `Sandbox.<name>` is a
  #   `Capsicum::Directory` (single) or `Array(Capsicum::Directory)` (array).
  #   Each handle is rights-limited (default `[:lookup, :read, :fstat]`). By
  #   default the rights `openat` and Crystal's IO machinery need are unioned in
  #   (`:lookup, :fcntl, :fstat, :seek`); pass `exact_rights: true` to apply
  #   exactly the listed rights (advanced — see `Capsicum::Directory.open`).
  #   Each handle is registered for transparent routing: `require
  #   "freebsd/capsicum/integrate/file"` routes `File.open`/`File.info?`/
  #   `File.exists?` beneath the base, and `freebsd/capsicum/integrate/dir`
  #   routes `Dir.children`/`Dir.entries`/`Dir.each_child`.
  # - `sqlite(name, path, rights: [...]?, exact_rights: false)` — pre-open the
  #   directory holding a SQLite database (`path`), register it, and install the
  #   `openat` VFS override so a WAL database reads and writes under `cap_enter`.
  #   The accessor `Sandbox.<name>` is the `Capsicum::Directory`. Rights default
  #   to `Capsicum::SQLITE_WAL_RIGHTS` (the full read+write WAL set). Requires
  #   `require "freebsd/capsicum/integrate/sqlite"` (and the `db`/`sqlite3`
  #   shards) in the program. Open the db by **absolute** path after the block.
  # - `bind name, host, port, rights: [...]?` — privileged `TCPServer`;
  #   `Sandbox.<name> : TCPServer`. The listener fd is rights-limited before
  #   `cap_enter`: `rights:` overrides, `rights: false` skips, and when omitted
  #   `DEFAULT_LISTENER_RIGHTS` (accept/event-loop plus the data-transfer rights that
  #   accepted connections inherit) is applied.
  #   Always binds before any `net`/`connect_dns` policy is installed
  #   (phase 2a, see above) no matter where `bind` appears in the block — a
  #   `net`/`connect_dns` policy is never permissive enough to allow this bind
  #   once installed.
  # - `close_inherited` / `close_inherited keep: [fd, ...]` / `close_inherited false`
  #   — on by default: right before `cap_enter` close the descriptors the process inherited from its
  #   parent (non-close-on-exec fds above stderr that existed at process start,
  #   before the runtime or any helper ran; see `Capsicum.close_inherited`),
  #   except those in `keep`. With `close_inherited false` every inherited fd
  #   keeps its full rights inside the sandbox. This library's own descriptors (Casper
  #   channels, helper sockets, privsep sockets) are created later and are
  #   never touched.
  # - `harden` / `harden false` — `Privsep.harden!` (no ptrace attach, no
  #   core dumps) before the privilege drop. Default: on in every `process`.
  # - `sandbox false` — **do not enter capability mode.** The process runs all
  #   its other directives (resources, Casper services, `harden`, `user`, the
  #   edges) but never calls `cap_enter`, so it keeps access to the global
  #   namespaces: files by path, `exec`, `/dev/zfs`, new sockets. Meant for a
  #   service process that cannot work in capability mode (it must `exec`
  #   `zfs`/`pf`, open `/dev/zfs`, create paths). Without a `user` directive
  #   the process also keeps the uid it was started with (root, for a daemon
  #   started by rc). This is the security-relevant choice of a graph, so it
  #   is loud: a line on stderr when the process starts, and a note in
  #   `privsep/THREAT.md`. Compensate with `user`, `jail`, `harden` and the
  #   edge limits. `sandbox` / `sandbox true` is the default.
  # - `jail name do … end` — create jail `name` with the `FreeBSD::Jail` DSL
  #   (owning descriptor: it is removed when the process exits) and move the
  #   process into it after its resources are open, before harden / privdrop /
  #   `cap_enter`. `jail name` without a block joins an existing jail. The
  #   `user` lookup and `chroot:` then happen inside the jail. Requires
  #   `require "freebsd/jail"`.
  #
  # Privilege-separated process graphs (see `FreeBSD::Privsep`):
  #
  # - `process :name do … end` — a `pdfork`ed child process with its own
  #   directives (any of the above except `audit_helper`/`helper`, plus the
  #   three below). Its resource accessors live in
  #   `FreeBSD::Sandbox::Processes::<Name>`.
  # - `serves Api, with: Handler` — the `Privsep.service` API the process
  #   (or main) serves; `Handler.new` runs after `cap_enter`. A configured
  #   handler: `with: Handler, args: {key: value}` (`Handler.new(**args)`) or
  #   `with: -> { Handler.new(FreeBSD::Sandbox::Processes::Kms.keyfile) }`
  #   (a factory proc, evaluated at the same point, after the process's
  #   `open`/`directory` resources exist). A factory that takes the edge,
  #   `with: ->(edge : FreeBSD::Privsep::Edge) { Handler.new(edge) }`, is
  #   called once per client edge and gives every client its own handler
  #   (the handler's `on_edge_closed` runs when that edge is gone).
  # - `talks_to :peer, …, limits: {…}` — an edge to `peer`, generating the typed
  #   client `FreeBSD::Sandbox.<peer>`. Limits: `Privsep::Limits`.
  #
  # With a graph, a phase 0 precedes everything: a pre-runtime
  # `main_user_code` frame creates one `SOCK_SEQPACKET` socketpair per edge
  # (plus main↔child supervision channels) and `pdfork`s each child. Every
  # process then runs phase 2 for its own directives and, after `cap_enter`,
  # wraps its socket ends in `Privsep::Edge`s; children serve forever.
  #
  # `rights:` elements may be `Symbol`s (`:accept`, `:read`, `:fstat`, …) or
  # `Capsicum::Capability::Right` constants, freely mixed in one array.
  #
  # ```
  # FreeBSD::Sandbox.define do
  #   user "nobody", chroot: "/var/empty"
  #   audit_helper
  #   net([:name2addr, :connect_dns]) { |b| b.allow_name2addr("example.com", "80") }
  #   open("db", File) { File.open("/var/db/app.sqlite", "r+") }
  #   bind "listener", "0.0.0.0", 8080
  # end
  #
  # db = FreeBSD::Sandbox.db             # => File
  # listener = FreeBSD::Sandbox.listener # => TCPServer
  # ```
  macro define(&block)
    {% directives = block.body.is_a?(Expressions) ? block.body.expressions : [block.body] %}
    {% directives = directives.reject(&.is_a?(Nop)) %}
    {% graph_kw = ["process", "talks_to", "serves", "run"] %}

    # ---- Process graph (privsep), collected at compile time -------------
    # scopes: {name, accessor namespace, setup directives, is_child}
    {% scopes = [{"main", "::FreeBSD::Sandbox", directives.reject { |e| e.is_a?(Call) && graph_kw.includes?(e.name.stringify) }, false}] %}
    {% serves = {} of Nil => Nil %}
    {% runs = {} of Nil => Nil %}
    {% restarts = {} of Nil => Nil %}
    {% rnames = [] of Nil %}
    {% calls = [] of Nil %}
    {% names = ["main"] %}
    {% for e in directives %}
      {% if e.is_a?(Call) && e.name == "process" %}
        {% pname = e.args[0].id.stringify %}
        {% e.raise "process: expected `process :name, restart: …, backoff: … do … end`" unless e.args.size == 1 && e.block %}
        {% e.raise "process name #{pname} is reserved" if pname == "main" %}
        {% e.raise "duplicate process #{pname}" if names.includes?(pname) %}
        {% names << pname %}
        {% rpolicy = "never" %}
        {% rmin = "1.second".id %}
        {% rmax = "30.seconds".id %}
        {% if e.named_args %}
          {% for na in e.named_args %}
            {% if na.name == "restart" %}
              {% rpolicy = na.value.id.stringify %}
              {% na.raise "process #{pname}: restart: expected :never, :on_failure or :always" unless ["never", "on_failure", "always"].includes?(rpolicy) %}
            {% elsif na.name == "backoff" %}
              {% na.raise "process #{pname}: backoff: expected a range like `1.second..30.seconds`" unless na.value.is_a?(RangeLiteral) %}
              {% rmin = na.value.begin %}
              {% rmax = na.value.end %}
            {% else %}
              {% na.raise "process #{pname}: unknown option #{na.name}" %}
            {% end %}
          {% end %}
        {% end %}
        {% restarts[pname] = {rpolicy, rmin, rmax} unless rpolicy == "never" %}
        {% rnames << pname unless rpolicy == "never" %}
      {% end %}
    {% end %}
    {% for e in directives %}
      {% if e.is_a?(Call) && graph_kw.includes?(e.name.stringify) %}
        {% owner = "main" %}
        {% list = [e] %}
        {% if e.name == "process" %}
          {% owner = e.args[0].id.stringify %}
          {% body = e.block.body.is_a?(Expressions) ? e.block.body.expressions : [e.block.body] %}
          {% body = body.reject(&.is_a?(Nop)) %}
          {% for d in body %}
            {% d.raise "process #{owner}: only directive calls are allowed" unless d.is_a?(Call) %}
            {% if ["audit_helper", "helper", "process"].includes?(d.name.stringify) %}
              {% d.raise "process #{owner}: `#{d.name}` is only allowed at the top level of Sandbox.define" %}
            {% end %}
          {% end %}
          {% scopes << {owner, "::FreeBSD::Sandbox::Processes::#{owner.camelcase.id}", body.reject { |dir| graph_kw.includes?(dir.name.stringify) }, true} %}
          {% list = body.select { |dir| graph_kw.includes?(dir.name.stringify) } %}
        {% end %}
        {% for d in list %}
          {% if d.name == "serves" %}
            {% d.raise "#{owner}: only one `serves` per process" if serves[owner] %}
            {% d.raise "#{owner}: a process either `serves` an API or `run`s code, not both" if runs[owner] %}
            {% handler = nil %}
            {% if d.named_args %}{% for na in d.named_args %}{% if na.name == "with" %}{% handler = na.value %}{% end %}{% end %}{% end %}
            {% d.raise "serves: expected `serves Api, with: HandlerClass`" unless d.args.size == 1 && handler %}
            {% hargs = nil %}
            {% if d.named_args %}{% for na in d.named_args %}{% if na.name == "args" %}{% hargs = na.value %}{% elsif na.name != "with" %}{% na.raise "serves: unknown option #{na.name}" %}{% end %}{% end %}{% end %}
            {% d.raise "serves: `args:` is only valid with a handler class (`with: Handler, args: {…}`)" if hargs && handler.is_a?(ProcLiteral) %}
            {% serves[owner] = {d.args[0], handler, hargs} %}
          {% elsif d.name == "run" %}
            {% d.raise "run: only valid inside a `process` (main continues into the program body)" if owner == "main" %}
            {% d.raise "run: expected `run { … }`" if !d.block || !d.args.empty? || d.named_args %}
            {% d.raise "#{owner}: only one `run` per process" if runs[owner] %}
            {% d.raise "#{owner}: a process either `serves` an API or `run`s code, not both" if serves[owner] %}
            {% runs[owner] = d.block %}
          {% elsif d.name == "talks_to" %}
            {% lim = nil %}
            {% if d.named_args %}
              {% for na in d.named_args %}
                {% if na.name == "limits" %}{% lim = na.value %}{% else %}{% na.raise "talks_to: unknown option #{na.name}" %}{% end %}
              {% end %}
            {% end %}
            {% d.raise "talks_to: expected `talks_to :peer, …`" if d.args.empty? %}
            {% for peer in d.args %}
              {% pname = peer.id.stringify %}
              {% peer.raise "talks_to #{pname}: no such process" unless names.includes?(pname) %}
              {% peer.raise "#{owner} cannot talk to itself" if pname == owner %}
              {% calls << {owner, pname, lim} %}
            {% end %}
          {% end %}
        {% end %}
      {% end %}
    {% end %}
    {% for c in calls %}
      {% unless serves[c[1]] %}
        {% raise "talks_to :#{c[1].id} (from #{c[0].id}): process #{c[1].id} serves nothing (add `serves Api, with: Handler`)" %}
      {% end %}
    {% end %}
    {% graph = names.size > 1 || !calls.empty? || serves.size > 0 %}
    # pairs: one socketpair per unordered pair of talking processes, plus
    # main <-> every child (the supervision channel). {a, b, limits}
    {% pairs = [] of Nil %}
    {% for c in calls %}
      {% found = false %}
      {% for p in pairs %}{% if (p[0] == c[0] && p[1] == c[1]) || (p[0] == c[1] && p[1] == c[0]) %}{% found = true %}{% end %}{% end %}
      {% unless found %}
        {% lim = c[2] %}
        {% for c2 in calls %}{% if lim == nil && ((c2[0] == c[0] && c2[1] == c[1]) || (c2[0] == c[1] && c2[1] == c[0])) %}{% lim = c2[2] %}{% end %}{% end %}
        {% pairs << {c[0], c[1], lim} %}
      {% end %}
    {% end %}
    {% for n in names %}
      {% if n != "main" %}
        {% found = false %}
        {% for p in pairs %}{% if (p[0] == "main" && p[1] == n) || (p[1] == "main" && p[0] == n) %}{% found = true %}{% end %}{% end %}
        {% pairs << {"main", n, nil} unless found %}
      {% end %}
    {% end %}
    {% for r, rspec in restarts %}
      {% for pair in pairs %}
        {% if (pair[0] == r && pair[1] != "main") || (pair[1] == r && pair[0] != "main") %}
          {% raise "process #{r.id}: a `restart:` process may only talk to main (its edges are re-created on every restart)" %}
        {% end %}
      {% end %}
    {% end %}
    {% callees = [] of Nil %}
    {% for c in calls %}{% callees << c[1] unless callees.includes?(c[1]) %}{% end %}

    {% if graph %}
      # Namespaces for accessors of resources declared inside `process`.
      {% for scope in scopes %}
        {% if scope[3] %}
          module {{ scope[1].id }}
          end
        {% end %}
      {% end %}

      # Typed peer clients: `FreeBSD::Sandbox.<peer>` in every process with a
      # `talks_to` edge to that peer.
      module ::FreeBSD::Sandbox
        {% for callee in callees %}
          {% api = serves[callee][0] %}
          @@__privsep_peer_{{ callee.id }} : {{ api }}::Client? = nil

          # :nodoc:
          def self.__set_peer_{{ callee.id }}(client : {{ api }}::Client) : Nil
            @@__privsep_peer_{{ callee.id }} = client
          end

          # :nodoc:
          # (Re)connect the client of `{{ callee.id }}` to a new edge: a
          # `restart:` process gets a fresh edge on every start, the caller's
          # client object stays the same.
          def self.__connect_peer_{{ callee.id }}(edge : ::FreeBSD::Privsep::Edge) : Nil
            if client = @@__privsep_peer_{{ callee.id }}
              client.__rebind(edge)
            else
              @@__privsep_peer_{{ callee.id }} = {{ api }}::Client.new(edge)
            end
          end

          # Client for process `{{ callee.id }}` (serves `{{ api }}`). Raises
          # `Privsep::NoEdgeError` in a process without a `talks_to` edge to it.
          def self.{{ callee.id }} : {{ api }}::Client
            @@__privsep_peer_{{ callee.id }} ||
              raise ::FreeBSD::Privsep::NoEdgeError.new("process #{::FreeBSD::Privsep.process_name} has no talks_to edge to {{ callee.id }}")
          end
        {% end %}
      end
    {% end %}

    # Generate a typed accessor + setter for every open/bind resource, inside
    # the scope's namespace (`FreeBSD::Sandbox` for main,
    # `FreeBSD::Sandbox::Processes::<Name>` for a `process`). The class var is
    # inferred to the handle's concrete type from the setter's parameter; the
    # getter exposes it non-nil. The setter is invoked in sequence during
    # phase 2 below.
    {% for scope in scopes %}
    module {{ scope[1].id }}
      {% for expr in scope[2] %}
        {% if expr.is_a?(Call) && expr.name == "open" %}
          {% rtype = expr.args[1] %}
          # Concrete handle type stated by the `open` directive, so the class
          # var is `T?` and the getter returns `T` with no runtime cast or box.
          @@{{ expr.args[0].id }} : {{ rtype }}? = nil

          # :nodoc:
          def self.__set_{{ expr.args[0].id }}(handle : {{ rtype }}) : Nil
            @@{{ expr.args[0].id }} = handle
          end

          # The handle opened by the `{{ expr.args[0].id }}` directive, typed
          # `{{ rtype }}`. Raises if accessed before setup ran (e.g. in a
          # helper child).
          def self.{{ expr.args[0].id }} : {{ rtype }}
            @@{{ expr.args[0].id }}.not_nil!
          end
        {% elsif expr.is_a?(Call) && expr.name == "directory" %}
          # `directory` takes a single path or an array of paths. The accessor
          # type follows the argument: one path -> Directory, an array literal ->
          # Array(Directory). The class var is inferred from the setter param.
          {% if expr.args[1].is_a?(ArrayLiteral) %}
            {% dir_type = "Array(::FreeBSD::Capsicum::Directory)".id %}
          {% else %}
            {% dir_type = "::FreeBSD::Capsicum::Directory".id %}
          {% end %}
          @@{{ expr.args[0].id }} : {{ dir_type }}? = nil

          # :nodoc:
          def self.__set_{{ expr.args[0].id }}(handle : {{ dir_type }}) : Nil
            @@{{ expr.args[0].id }} = handle
          end

          # The directory handle(s) opened by the `{{ expr.args[0].id }}`
          # directive, typed `{{ dir_type }}`. Raises if accessed before setup
          # ran (e.g. in a helper child).
          def self.{{ expr.args[0].id }} : {{ dir_type }}
            @@{{ expr.args[0].id }}.not_nil!
          end
        {% elsif expr.is_a?(Call) && expr.name == "sqlite" %}
          # `sqlite` opens one directory (holding the db + its WAL sidecars) and
          # exposes it as a `Directory`, like the single-path `directory` form.
          @@{{ expr.args[0].id }} : ::FreeBSD::Capsicum::Directory? = nil

          # :nodoc:
          def self.__set_{{ expr.args[0].id }}(handle : ::FreeBSD::Capsicum::Directory) : Nil
            @@{{ expr.args[0].id }} = handle
          end

          # The database directory opened by the `{{ expr.args[0].id }}` sqlite
          # directive, typed `::FreeBSD::Capsicum::Directory`. Raises if accessed
          # before setup ran (e.g. in a helper child).
          def self.{{ expr.args[0].id }} : ::FreeBSD::Capsicum::Directory
            @@{{ expr.args[0].id }}.not_nil!
          end
        {% elsif expr.is_a?(Call) && expr.name == "bind" %}
          @@{{ expr.args[0].id }} : ::TCPServer? = nil

          # :nodoc:
          def self.__set_{{ expr.args[0].id }}(handle : ::TCPServer) : Nil
            @@{{ expr.args[0].id }} = handle
          end

          # The `::TCPServer` bound by the `{{ expr.args[0].id }}` directive.
          # Raises if accessed before setup ran (e.g. in a helper child).
          def self.{{ expr.args[0].id }} : ::TCPServer
            @@{{ expr.args[0].id }}.not_nil!
          end
        {% end %}
      {% end %}
    end
    {% end %}

    {% if flag?(:freebsd) || flag?(:dragonfly) %}
      {% if names.size > 1 %}
        # --- Phase 0: privsep process graph (pre-runtime) --------------------
        # Defined *before* the phase-1 helper overrides, so it is the inner
        # frame of the `main_user_code` chain: helpers fork first (and never
        # inherit privsep sockets), then this frame creates one socketpair
        # per edge and pdforks every child. Each child drops every fd that is
        # not its own (including inherited helper clients) and boots the
        # runtime; `previous_def` never returns in a child (it serves forever
        # and `_exit`s).
        def Crystal.main_user_code(argc : Int32, argv : UInt8**)
          if ::FreeBSD::Privsep.child? || ::FreeBSD::Casper::Helper.is_helper || ::FreeBSD::Casper::Helper.detached?
            previous_def
            return
          end
          {% if restarts.size > 0 %}
            # The privileged spawner is forked first, while this process
            # still has the rights it was started with, and before any pair
            # exists (so it holds none).
            ::FreeBSD::Privsep::Graph::Spawner.start(argc, argv, [
              {% for rn in rnames %}
                {% for pair, pi in pairs %}
                  {% if (pair[0] == rn && pair[1] == "main") || (pair[1] == rn && pair[0] == "main") %}
                    { {{ rn }}, {{ pi }}, {{ pair[0] == rn ? 0 : 1 }}, ({{ restarts[rn][1] }}).total_milliseconds.to_i },
                  {% end %}
                {% end %}
              {% end %}
            ] of ::FreeBSD::Privsep::Graph::Spawner::Entry)
          {% end %}
          ::FreeBSD::Privsep::Graph.create_pairs({{ pairs.size }})
          {% for n in names %}
            {% if n != "main" %}
              ::FreeBSD::Privsep::Graph.fork_child({{ n }}, {{ pairs.map { |pair| {pair[0], pair[1]} } }}) { previous_def }
            {% end %}
          {% end %}
          ::FreeBSD::Privsep::Graph.keep_only("main", {{ pairs.map { |pair| {pair[0], pair[1]} } }})
          previous_def
        end
      {% end %}

      # --- Phase 1: pre-runtime helpers ------------------------------------
      # These macros inject their own Crystal.main_user_code override, forking
      # before the runtime. Emit them first so the override is in place.
      {% for expr in directives %}
        {% if expr.is_a?(Call) && expr.name == "audit_helper" %}
          FreeBSD::Casper.register_audit_helper(
            {% if expr.args.size > 0 %}{{ expr.args[0] }}{% else %}"audit"{% end %})
        {% elsif expr.is_a?(Call) && expr.name == "helper" %}
          FreeBSD::Casper::Helper.register(name: {{ expr.args[0] }}) {{ expr.block }}
        {% end %}
      {% end %}

      # --- Phase 1b: inherited-descriptor snapshot ---------------------------
      # Defined after every helper override, so it is the outermost frame and
      # runs first: the recorded list is exactly what the parent process
      # handed over (the `close_inherited` directive sweeps only those).
      def Crystal.main_user_code(argc : Int32, argv : UInt8**)
        {% if restarts.size > 0 %}
          # A re-executed `restart:` child becomes an ordinary graph child here.
          ::FreeBSD::Privsep::Graph.adopt_respawn!({{ pairs.size }})
        {% end %}
        ::FreeBSD::Capsicum.snapshot_inherited!
        previous_def
      end

      # --- Phase 1c: daemonize (outermost frame) --------------------------
      {% for expr in directives %}
        {% if expr.is_a?(Call) && expr.name == "daemonize" %}
          {% dpid = nil %}{% dlog = nil %}{% dflag = "--daemonize" %}
          {% expr.raise "daemonize: expected `daemonize pidfile: \"…\", log: \"…\"[, flag: \"--daemonize\" | nil]`" unless expr.args.empty? && expr.named_args %}
          {% for na in expr.named_args %}
            {% if na.name == "pidfile" %}{% dpid = na.value %}
            {% elsif na.name == "log" %}{% dlog = na.value %}
            {% elsif na.name == "flag" %}{% dflag = na.value %}
            {% else %}{% na.raise "daemonize: unknown option #{na.name}" %}
            {% end %}
          {% end %}
          {% for v in [dpid, dlog] %}{% expr.raise "daemonize: pidfile: and log: must be string literals (the process detaches before the runtime starts)" unless v == nil || v.is_a?(StringLiteral) %}{% end %}
          {% expr.raise "daemonize: flag: must be a string literal or nil" unless dflag == nil || dflag.is_a?(StringLiteral) %}
          def Crystal.main_user_code(argc : Int32, argv : UInt8**)
            argc = ::FreeBSD::Sandbox.__daemonize(argc, argv, {{ dflag }}, {{ dpid }}, {{ dlog }})
            previous_def
          end
        {% end %}
      {% end %}

      # --- Phase 2: post-runtime setup, privdrop, sandbox ------------------
      # One guard for the whole block: a pdfork helper child must not run any
      # of this (it owns no Casper channel; cap_init there deadlocks).
      unless FreeBSD::Casper::Helper.is_helper
        {% for scope in scopes %}
        {% sname = scope[0]; ns = scope[1].id; is_child = scope[3] %}
        {% if graph %}
        if ::FreeBSD::Privsep.process_name == {{ sname }}
        {% end %}
        # `bind` directives always run before any Casper net-policy directive
        # (`net`/`connect_dns`), regardless of the order the caller wrote them
        # in the block. `casper/integrate/net`'s `Socket#bind` override routes
        # *every* bind through `cap_bind` once any `system.net` policy is
        # installed — including a `bind` directive's own privileged listener
        # bind, which happens via plain `Socket#bind` inside `__bind_listener`.
        # A `net`/`connect_dns` policy only ever grants `Name2Addr`/`ConnectDNS`
        # /`Connect`, never `Bind`, so if the policy is installed first,
        # `__bind_listener`'s bind is rejected with `cap_bind: Capabilities
        # insufficient` — a real regression, reproduced by
        # spec/sandbox/http_proxy_spec.cr requiring `connect_dns` before
        # `bind` in its fixture. Reordering here (rather than just documenting
        # "write bind first") makes every caller safe regardless of block
        # order, matching `__bind_listener`'s own doc comment that it "must
        # not depend on any installed Casper policy".
        {% bind_directives = scope[2].select { |e| e.is_a?(Call) && e.name == "bind" } %}
        {% other_directives = scope[2].reject { |e| e.is_a?(Call) && e.name == "bind" } %}
        {% ordered_directives = bind_directives + other_directives %}
        {% privdrop = nil %}
        {% harden = is_child %}
        {% sandbox_on = true %}
        {% jail_dir = nil %}
        {% close_dir = nil %}
        {% close_off = false %}
        {% for expr in ordered_directives %}
          {% if expr.is_a?(Call) %}
            {% if expr.name == "user" %}
              {% privdrop = expr %}
            {% elsif expr.name == "jail" %}
              {% expr.raise "#{sname.id}: only one `jail` directive per process" if jail_dir %}
              {% expr.raise "jail: expected `jail \"name\"` or `jail \"name\" do … end`" if expr.args.size != 1 || expr.named_args %}
              {% expr.raise "jail: add `require \"freebsd/jail\"` to use the jail directive" unless parse_type("FreeBSD::Jail").resolve? %}
              {% jail_dir = expr %}
            {% elsif expr.name == "harden" %}
              {% harden = expr.args.empty? || expr.args[0] %}
            {% elsif expr.name == "sandbox" %}
              {% expr.raise "sandbox: expected `sandbox`, `sandbox true` or `sandbox false`" if expr.args.size > 1 || expr.named_args || (expr.args.size == 1 && !expr.args[0].is_a?(BoolLiteral)) %}
              {% sandbox_on = expr.args.empty? || expr.args[0] %}
            {% elsif expr.name == "close_inherited" %}
              {% if expr.args.size == 1 && expr.args[0].is_a?(BoolLiteral) && !expr.named_args %}
                {% close_off = !expr.args[0] %}
              {% else %}
                {% expr.raise "close_inherited: expected `close_inherited`, `close_inherited keep: [fd, ...]` or `close_inherited false`" unless expr.args.empty? %}
                {% if expr.named_args %}{% for na in expr.named_args %}{% na.raise "close_inherited: unknown option #{na.name}" unless na.name == "keep" %}{% end %}{% end %}
                {% close_dir = expr %}
              {% end %}
            {% elsif expr.name == "net" %}
              FreeBSD::Casper.register_net({{ expr.args[0] }}) {{ expr.block }}
            {% elsif expr.name == "connect_dns" %}
              FreeBSD::Casper.register_connect_dns({{ expr.args.splat }})
            {% elsif expr.name == "pwd" %}
              FreeBSD::Casper.register_pwd({{ (expr.named_args ? expr.named_args.splat : "").id }}) {{ expr.block }}
            {% elsif expr.name == "grp" %}
              FreeBSD::Casper.register_grp({{ (expr.named_args ? expr.named_args.splat : "").id }}) {{ expr.block }}
            {% elsif expr.name == "sysctl" %}
              FreeBSD::Casper.register_sysctl({{ (expr.named_args ? expr.named_args.splat : "").id }}) {{ expr.block }}
            {% elsif expr.name == "syslog" %}
              FreeBSD::Casper.register_syslog({{ expr.args.splat }})
            {% elsif expr.name == "fileargs" %}
              FreeBSD::Casper.register_fileargs({{ expr.args.splat }})
            {% elsif expr.name == "tz_data" %}
              ::FreeBSD::Sandbox.prime_tz_data!
            {% elsif expr.name == "tls_context" %}
              ::FreeBSD::Sandbox.prime_tls_context!
            {% elsif expr.name == "open" %}
              {{ ns }}.__set_{{ expr.args[0].id }}({{ expr.block.body }})
              {% rights = nil %}
              {% if expr.named_args %}{% for na in expr.named_args %}{% if na.name == "rights" %}{% rights = na.value %}{% end %}{% end %}{% end %}
              {% if rights != nil && rights != false %}
                {% rtype = expr.args[1] %}
                {% unless rtype.resolve <= IO::FileDescriptor || rtype.resolve <= Socket %}
                  {{ expr.raise "rights: requires an fd-bearing handle (IO::FileDescriptor or Socket), got #{rtype}" }}
                {% end %}
                ::FreeBSD::Sandbox.__apply_rights({{ ns }}.{{ expr.args[0].id }}.fd, {{ rights }})
              {% elsif rights == nil && expr.args[1].resolve <= IO::FileDescriptor %}
                # No `rights:` on a file handle: limit it to what its open
                # mode needs (`rights: false` keeps the old unrestricted fd).
                ::FreeBSD::Sandbox.__apply_default_file_rights({{ ns }}.{{ expr.args[0].id }}.fd)
              {% end %}
            {% elsif expr.name == "directory" %}
              {% rights = nil %}
              {% exact = false %}
              {% if expr.named_args %}{% for na in expr.named_args %}{% if na.name == "rights" %}{% rights = na.value %}{% elsif na.name == "exact_rights" %}{% exact = na.value %}{% end %}{% end %}{% end %}
              {% if rights == nil %}{% rights = "[:lookup, :read, :fstat]".id %}{% end %}
              {% if expr.args[1].is_a?(ArrayLiteral) %}
                {{ ns }}.__set_{{ expr.args[0].id }}(::FreeBSD::Sandbox.__open_directories({{ expr.args[1] }}, {{ rights }}, {{ exact }}))
              {% else %}
                {{ ns }}.__set_{{ expr.args[0].id }}(::FreeBSD::Sandbox.__open_directory({{ expr.args[1] }}, {{ rights }}, {{ exact }}))
              {% end %}
            {% elsif expr.name == "sqlite" %}
              {% rights = nil %}
              {% exact = false %}
              {% if expr.named_args %}{% for na in expr.named_args %}{% if na.name == "rights" %}{% rights = na.value %}{% elsif na.name == "exact_rights" %}{% exact = na.value %}{% end %}{% end %}{% end %}
              {% if rights == nil %}{% rights = "::FreeBSD::Capsicum::SQLITE_WAL_RIGHTS".id %}{% end %}
              {{ ns }}.__set_{{ expr.args[0].id }}(::FreeBSD::Sandbox.__open_sqlite_dir({{ expr.args[1] }}, {{ rights }}, {{ exact }}))
            {% elsif expr.name == "bind" %}
              {{ ns }}.__set_{{ expr.args[0].id }}(::FreeBSD::Sandbox.__bind_listener({{ expr.args[1] }}, {{ expr.args[2] }}))
              {% rights = nil %}
              {% rights_given = false %}
              {% if expr.named_args %}{% for na in expr.named_args %}{% if na.name == "rights" %}{% rights = na.value %}{% rights_given = true %}{% end %}{% end %}{% end %}
              {% if rights_given && rights == false %}
                # rights: false — keep the listener fd unrestricted.
              {% else %}
                ::FreeBSD::Sandbox.__apply_rights(
                  {{ ns }}.{{ expr.args[0].id }}.fd,
                  {% if rights_given %}{{ rights }}{% else %}::FreeBSD::Sandbox::DEFAULT_LISTENER_RIGHTS{% end %})
              {% end %}
            {% elsif expr.name == "audit_helper" || expr.name == "helper" || expr.name == "daemonize" %}
              {% expr.raise "daemonize is only allowed in the main scope" if expr.name == "daemonize" && is_child %}
              # handled in phase 1
            {% else %}
              {{ expr.raise "unknown FreeBSD::Sandbox directive: #{expr.name}" }}
            {% end %}
          {% else %}
            {{ expr.raise "FreeBSD::Sandbox.define block may only contain directive calls" }}
          {% end %}
        {% end %}

        # Enter the jail after every resource is open (fds survive
        # jail_attach), before hardening, the privilege drop and cap_enter. The
        # `user` lookup and any `chroot:` then happen inside the jail.
        {% if jail_dir %}
          ::FreeBSD::Jail.enter({{ jail_dir.args[0] }}) {% if jail_dir.block %}{{ jail_dir.block }}{% end %}
        {% end %}

        # Anti-debug before the drop (default on in every privsep child).
        {% if harden %}
          ::FreeBSD::Privsep.harden!
        {% end %}

        # Privilege drop last (after every resource is open), then cap_enter.
        {% if privdrop %}
          ::FreeBSD::Sandbox.__privdrop_config(
            {% for arg in privdrop.args %}{{ arg }}, {% end %}
            {% if privdrop.named_args %}{% for na in privdrop.named_args %}{{ na.name }}: {{ na.value }}, {% end %}{% end %}
          ).drop!
        {% end %}
        {% unless close_off %}
          # Sweep of the descriptors the process inherited at start (snapshot
          # taken before the runtime or any helper existed): on by default,
          # `close_inherited false` turns it off, `close_inherited keep: [...]`
          # spares some.
          ::FreeBSD::Capsicum.close_inherited(
            keep: {% if close_dir && close_dir.named_args %}{{ close_dir.named_args[0].value }}{% else %}[] of Int32{% end %},
            only: ::FreeBSD::Capsicum.inherited_snapshot || [] of ::FreeBSD::Capsicum::Descriptor)
        {% end %}
        {% if sandbox_on %}
          FreeBSD::Capsicum.sandbox!
        {% else %}
          # `sandbox false`: stay out of capability mode, loudly.
          ::FreeBSD::Sandbox.__announce_unsandboxed({{ sname }})
        {% end %}

        {% if graph %}
          # --- Phase 3: privsep edges (sandboxed) ----------------------------
          {% if serves[sname] %}
            {% h = serves[sname][1] %}
            {% per_edge = h.is_a?(ProcLiteral) && h.args.size == 1 %}
            {% if per_edge %}
              # `with: ->(edge : Privsep::Edge) { Handler.new(edge) }`: one
              # handler per edge, built below when the edge exists (after
              # cap_enter, resources open).
            {% elsif h.is_a?(ProcLiteral) %}
              # `with: -> { Handler.new(…) }`: the factory runs here, after
              # cap_enter (or without it for `sandbox false`); resources of
              # `open`/`directory` directives are reachable from it.
              __privsep_handler = ({{ h }}).call
            {% elsif serves[sname][2] %}
              __privsep_handler = {{ h }}.new(**{{ serves[sname][2] }})
            {% else %}
              __privsep_handler = {{ h }}.new
            {% end %}
          {% end %}
          __privsep_edges = [] of ::FreeBSD::Privsep::Edge
          __privsep_control = [] of ::FreeBSD::Privsep::Edge
          {% for pair, i in pairs %}
            {% if pair[0] == sname || pair[1] == sname %}
              {% side = pair[0] == sname ? 0 : 1 %}
              {% other = pair[0] == sname ? pair[1] : pair[0] %}
              {% s_calls = calls.any? { |call| call[0] == sname && call[1] == other } %}
              {% o_calls = calls.any? { |call| call[0] == other && call[1] == sname } %}
              {% if sname == "main" && restarts[other] %}
                {% rs = restarts[other] %}
                __privsep_build_{{ other.id }} = ->(__sock : ::UNIXSocket) {
                  __e = ::FreeBSD::Privsep::Edge.new(__sock, peer: {{ other }}, local: {{ sname }},
                    limits: ::FreeBSD::Privsep::Limits.new({% if pair[2] %}**{{ pair[2] }}{% end %}))
                  {% if o_calls %}
                    {% if per_edge %}
                      __e.serve(({{ serves[sname][1] }}).call(__e))
                    {% else %}
                      __e.serve(__privsep_handler)
                    {% end %}
                  {% end %}
                  {% if s_calls %}
                    ::FreeBSD::Sandbox.__connect_peer_{{ other.id }}(__e)
                  {% end %}
                  ::FreeBSD::Privsep::Graph.attach_restartable({{ other }}, __e)
                  __e.start
                  nil
                }
                {% sidx = 0 %}{% for rn, ri in rnames %}{% if rn == other %}{% sidx = ri %}{% end %}{% end %}
                ::FreeBSD::Privsep::Graph.register_restart({{ other }}, {{ i }}, {{ sidx }}, {{ pair[0] == other ? 0 : 1 }},
                  ::FreeBSD::Privsep::Graph::Restart::{{ rs[0].camelcase.id }}, {{ rs[1] }}, {{ rs[2] }},
                  __privsep_build_{{ other.id }})
                __privsep_build_{{ other.id }}.call(::FreeBSD::Privsep::Graph.socket({{ i }}, {{ side }}))
              {% else %}
              __privsep_edge = ::FreeBSD::Privsep::Edge.new(
                ::FreeBSD::Privsep::Graph.socket({{ i }}, {{ side }}),
                peer: {{ other }}, local: {{ sname }},
                limits: ::FreeBSD::Privsep::Limits.new({% if pair[2] %}**{{ pair[2] }}{% end %}))
              {% if o_calls %}
                {% if per_edge %}
                  __privsep_edge.serve(({{ serves[sname][1] }}).call(__privsep_edge))
                {% else %}
                  __privsep_edge.serve(__privsep_handler)
                {% end %}
              {% end %}
              {% if s_calls %}
                ::FreeBSD::Sandbox.__set_peer_{{ other.id }}({{ serves[other][0] }}::Client.new(__privsep_edge))
              {% end %}
              __privsep_edges << __privsep_edge
              {% if sname == "main" || other == "main" %}
                __privsep_control << __privsep_edge
              {% end %}
              {% end %}
            {% end %}
          {% end %}
          {% if sname == "main" %}
            {% if directives.any? { |e| e.is_a?(Call) && e.name == "audit_helper" } %}
              ::FreeBSD::Privsep::Graph.on_audit do |__event|
                ::FreeBSD::Casper::AuditHelper::Event.write(::FreeBSD::Audit::AUE::DetectionFinding) do |__r|
                  __r.subject
                  __r.text "privsep #{__event.kind.to_s.downcase} process=#{__event.process} peer=#{__event.peer}: #{__event.reason}"
                  __r.return_failure
                end
              end
            {% end %}
            ::FreeBSD::Privsep::Graph.supervise_main(__privsep_control)
          {% else %}
            ::FreeBSD::Privsep::Graph.supervise_child(__privsep_control.first)
          {% end %}
          __privsep_edges.each(&.start)
          {% if is_child %}
            {% if runs[sname] %}
              {{ runs[sname].body }}
              ::FreeBSD::Privsep::Graph.run_done
            {% else %}
              ::FreeBSD::Privsep::Graph.serve_forever
            {% end %}
          {% end %}
        end
        {% end %}
        {% end %}
      end
    {% end %}
  end

  # :nodoc:
  # `sandbox false`: say so on stderr, with the uid the process runs as.
  def self.__announce_unsandboxed(process : String) : Nil
    uid = LibC.getuid
    STDERR.puts "sandbox[#{process}]: PRIVILEGED PROCESS: capability mode is OFF (`sandbox false`), uid #{uid}#{uid == 0 ? " (root)" : ""}"
    STDERR.flush
  end

  # The real user id the process is running as — after the `user` privilege
  # drop, this is the dropped-to uid. `getuid(2)` is permitted in capability
  # mode, so this works from the sandboxed body; it's the natural value for an
  # audit `subject` token. Returns the invoking uid when no `user` drop was
  # declared.
  def self.uid : LibC::UidT
    LibC.getuid
  end

  # The real group id the process is running as — after the `user` privilege
  # drop, the dropped-to gid (or the invoking gid when no drop was declared).
  # `getgid(2)` is permitted in capability mode. See `.uid`.
  def self.gid : LibC::GidT
    LibC.getgid
  end

  # Prime the local timezone cache by forcing `Time::Location.local` to load
  # `/etc/localtime` now, while the filesystem is still reachable. The result is
  # memoized (`Time::Location.class_property local`), so every later `Time.local`
  # reuses it without touching the filesystem — including from a sandboxed body.
  # Idempotent (delegates to `Time::Location.local`'s own memoization, so a
  # second call — e.g. from a `tz_data` directive after this already ran
  # standalone — is a cheap no-op).
  #
  # Callable standalone, independent of any `Sandbox.define` call — see
  # `.prime_tls_context!` for why a program might need to prime before
  # `Sandbox.define` even starts. Use the `tz_data` directive instead when
  # priming right before `Sandbox.define`'s own cap_enter is early enough.
  def self.prime_tz_data! : Nil
    Time::Location.local
  end

  # :nodoc:
  # Build a `PrivdropConfig` from a positional username form: `user "nobody"`.
  def self.__privdrop_config(username : String, *,
                             chroot : String? = nil,
                             scrub_env : Bool = true) : PrivdropConfig
    PrivdropConfig.new(username: username, chroot: chroot, scrub_env: scrub_env)
  end

  # :nodoc:
  # Build a `PrivdropConfig` from the id form: `user uid: u, gid: g`.
  def self.__privdrop_config(*, uid : LibC::UidT, gid : LibC::GidT,
                             username : String? = nil,
                             chroot : String? = nil,
                             scrub_env : Bool = true) : PrivdropConfig
    PrivdropConfig.new(uid: uid, gid: gid, username: username,
      chroot: chroot, scrub_env: scrub_env)
  end

  # :nodoc:
  # Open a privileged TCP listener bound to `host`:`port` without name
  # resolution. `host` must be a literal IP (e.g. "0.0.0.0", "127.0.0.1", "::").
  # Avoiding `getaddrinfo` matters because an installed Casper net policy routes
  # DNS through the limited helper — a `bind` during setup must not depend on it.
  #
  # This also must not depend on any *bind* policy: once `casper/integrate/net`
  # is required and a Casper net service is installed, `Socket#bind` (called by
  # `server.bind` below) is globally routed through `cap_bind`, and a
  # `net`/`connect_dns` policy never grants `Mode::Bind`. `define`'s phase 2
  # accordingly always emits every `bind` directive before any `net`/
  # `connect_dns` directive, so by the time this runs no net service is
  # installed yet and `server.bind` takes the ordinary unrestricted path.
  def self.__bind_listener(host : String, port : Int) : ::TCPServer
    addr = ::Socket::IPAddress.new(host, port.to_i)
    server = ::TCPServer.new(addr.family)
    begin
      # The family constructor (unlike `TCPServer.new(host, port)`) does not set
      # SO_REUSEADDR; without it a restarted service can't rebind its port
      # while TIME_WAIT sockets from the previous process linger (#6).
      server.reuse_address = true
      server.bind(addr)
      server.listen
    rescue ex
      server.close
      raise ex
    end
    server
  end

  # :nodoc:
  # Open `path` as a `Capsicum::Directory` (before cap_enter), limit its rights,
  # and register it for transparent `File.open` routing. Used by the single-path
  # form of the `directory` directive.
  def self.__open_directory(path : String,
                            rights : Enumerable(Symbol | ::FreeBSD::Capsicum::Capability::Right),
                            exact_rights : Bool = false) : ::FreeBSD::Capsicum::Directory
    dir = ::FreeBSD::Capsicum::Directory.open(path, rights: rights, exact_rights: exact_rights)
    ::FreeBSD::Capsicum.register_directory(dir)
    dir
  end

  # :nodoc:
  # Open and register each of `paths` (see `__open_directory`); used by the
  # array form of the `directory` directive. Returns the handles in order.
  def self.__open_directories(paths : Enumerable(String),
                              rights : Enumerable(Symbol | ::FreeBSD::Capsicum::Capability::Right),
                              exact_rights : Bool = false) : Array(::FreeBSD::Capsicum::Directory)
    paths.map { |path| __open_directory(path, rights, exact_rights) }
  end

  # :nodoc:
  # Open `path` as a `Capsicum::Directory` (before cap_enter) with the rights a
  # read+write WAL database needs, register it, and install the SQLite VFS
  # `openat` override — used by the `sqlite` directive. Requires
  # `freebsd/capsicum/integrate/sqlite` to have been required by the program
  # (it provides `register_sqlite_dir` and links libsqlite3).
  def self.__open_sqlite_dir(path : String,
                             rights : Enumerable(Symbol | ::FreeBSD::Capsicum::Capability::Right),
                             exact_rights : Bool = false) : ::FreeBSD::Capsicum::Directory
    ::FreeBSD::Capsicum.register_sqlite_dir(path, rights: rights, exact_rights: exact_rights)
  end

  # :nodoc:
  # Build a `Capability::Rights` from a list of `Symbol`/`Right` and apply it as
  # the hard limit on `fd`. Used by the `open`/`bind` directives' `rights:`
  # option. Each element is coerced through `Right.from`, so `:accept` and
  # `Capsicum::Capability::Right::Accept` are interchangeable in one list.
  def self.__apply_rights(fd : Int32,
                          rights : Enumerable(Symbol | ::FreeBSD::Capsicum::Capability::Right)) : Nil
    set = ::FreeBSD::Capsicum::Capability::Rights.new
    rights.each { |right| set.set(::FreeBSD::Capsicum::Capability::Right.from(right)) }
    set.apply_to(fd)
  end

  # :nodoc:
  # Default rights of an `open` handle that is a file: reading, or reading and
  # writing, according to how the descriptor was opened, plus the rights
  # Crystal IO needs. Never `fchmod`, `fchown`, `ftruncate`, `futimes` or
  # mapping executable, which a compromised body has no use for.
  def self.__apply_default_file_rights(fd : Int32) : Nil
    flags = LibC.fcntl(fd, LibC::F_GETFL)
    raise ::FreeBSD::Capsicum::Error.from_errno("fcntl(F_GETFL)") if flags < 0
    set = ::FreeBSD::Capsicum::Capability::Rights.new(
      :seek, :fstat, :fcntl, :event, :flock, :mmap)
    access = flags & 3 # O_ACCMODE
    set.set(:read) unless access == LibC::O_WRONLY
    set.set(:write, :fsync) unless access == LibC::O_RDONLY
    set.apply_to(fd)
  end
end
