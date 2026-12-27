require "./edge"
require "./fields"

module FreeBSD::Privsep
  # :nodoc:
  # Payload of an `Error` frame. `code` 0 is an undeclared exception; `n > 0`
  # is the n-th `error` declared in the service, whose fields travel packed
  # in `fields`.
  record ErrorPayload, code : UInt32, remote_class : String, message : String, fields : Bytes? do
    include ::FreeBSD::Privsep::Fields
  end

  # Declare a privsep API. Generates, inside module `Name`:
  #
  # * `Name::Client` — typed methods for every `rpc`, `on_<event>` hooks for
  #   every `event`, and typed re-raise of every declared `error`;
  # * `Name::Handler` — abstract server class: subclass it and implement one
  #   method per `rpc`; call `emit_<event>(…)` to notify connected clients;
  # * one exception class per `error` (subclass of `Privsep::RemoteError`);
  # * `Name::API_ID` — 64-bit hash of the declaration, checked during the
  #   handshake so both ends always agree on the protocol.
  #
  # Directives:
  #
  # - `rpc name(arg : Type, …), returns: Type, timeout: span, rights: [...]`
  #   — `returns:` defaults to `Nil`; `timeout:` overrides the edge default;
  #   `rights:` applies only when `returns: IO::FileDescriptor` and limits the
  #   returned descriptor with `cap_rights_limit` before it is sent; the
  #   rights Crystal IO needs (`Privsep::FD_IO_RIGHTS`) are added unless
  #   `exact_rights: true`.
  # - `event name(arg : Type, …)` — one-way notification, server → client.
  # - `error Name, field : Type, …` — a typed error the handler may raise and
  #   the client re-raises as the same class. Only its *fields* cross the
  #   wire (never a free-form message). `error Name, …, benign: true` marks an
  #   expected refusal (allow-list denial, not found): answering it does not
  #   count against the peer's `error_budget`/`error_rate` (rate and in-flight
  #   limits still apply). Undeclared exceptions always count.
  # - `expose_errors` — send the message of *undeclared* exceptions to the
  #   client (default: `"internal error"`, so messages cannot leak secrets).
  #
  # Argument and return types: `Bool`, integers, `String`, `Bytes`, nilable
  # versions of those, and records including `NVList::Serializable`. An
  # argument (or the return type) of type `IO::FileDescriptor` is passed as
  # a descriptor via `SCM_RIGHTS`; the sender keeps its own copy (the edge
  # sends a `dup`). `Privsep::Secret` is refused unless the rpc says
  # `allow_secret: true`.
  #
  # Every payload is decoded defensively: a missing field, a field of the
  # wrong type, an unknown op, or the wrong number of descriptors is a
  # protocol violation and traps the edge.
  #
  # ```
  # FreeBSD::Privsep.service KMS do
  #   rpc sign(key_id : String, data : Bytes), returns: Bytes, timeout: 2.seconds
  #   rpc open_log(name : String), returns: IO::FileDescriptor, rights: [:write, :fstat]
  #   event key_rotated(key_id : String)
  #   error KeyNotFound, key_id : String
  # end
  #
  # class MyKMS < KMS::Handler
  #   def sign(key_id : String, data : Bytes) : Bytes
  #     raise KMS::KeyNotFound.new(key_id: key_id) unless key_id == "k1"
  #     OpenSSL::HMAC.digest(:sha256, KEY, data)
  #   end
  #
  #   def open_log(name : String) : IO::FileDescriptor
  #     File.open("/var/log/kms/#{name}.log", "a")
  #   end
  # end
  # ```
  macro service(name, &block)
    {% exprs = block.body.is_a?(Expressions) ? block.body.expressions : [block.body] %}
    {% rpcs = [] of Nil %}
    {% events = [] of Nil %}
    {% errors = [] of Nil %}
    {% expose = false %}
    {% for e in exprs %}
      {% if e.is_a?(Nop) %}
      {% elsif !e.is_a?(Call) %}
        {% e.raise "Privsep.service #{name}: expected rpc/event/error/expose_errors, got #{e}" %}
      {% elsif e.name == "rpc" %}
        {% sig = e.args[0] %}
        {% unless e.args.size == 1 && (sig.is_a?(Call) || sig.is_a?(Var)) %}
          {% e.raise "rpc: expected `rpc name(arg : Type, …), returns: Type`" %}
        {% end %}
        {% params = sig.is_a?(Call) ? sig.args : [] of Nil %}
        {% mname = sig.is_a?(Call) ? sig.name.id : sig.id %}
        {% for p in params %}
          {% p.raise "rpc #{mname}: arguments must be typed (`name : Type`)" unless p.is_a?(TypeDeclaration) %}
          {% p.raise "rpc #{mname}: argument #{p.var} may not start with an underscore (the `_…` keys of a message are reserved)" if p.var.stringify.starts_with?("_") %}
        {% end %}
        {% returns = nil %}
        {% timeout = nil %}
        {% rights = nil %}
        {% allow_secret = false %}
        {% exact_rights = false %}
        {% if e.named_args %}
          {% for na in e.named_args %}
            {% if na.name == "returns" %}
              {% returns = na.value %}
            {% elsif na.name == "timeout" %}
              {% timeout = na.value %}
            {% elsif na.name == "rights" %}
              {% rights = na.value %}
            {% elsif na.name == "exact_rights" %}
              {% exact_rights = na.value %}
            {% elsif na.name == "allow_secret" %}
              {% allow_secret = na.value %}
            {% else %}
              {% na.raise "rpc #{mname}: unknown option #{na.name}" %}
            {% end %}
          {% end %}
        {% end %}
        {% returns_fd = returns && returns.stringify.ends_with?("IO::FileDescriptor") %}
        {% rights.raise "rpc #{mname}: rights: requires returns: IO::FileDescriptor" if rights && !returns_fd %}
        {% unless allow_secret %}
          {% for t in params.map(&.type) + (returns ? [returns] : [] of Nil) %}
            {% if t.stringify.ends_with?("Privsep::Secret") %}
              {% e.raise "rpc #{mname}: Privsep::Secret crosses the wire only with `allow_secret: true`" %}
            {% end %}
          {% end %}
        {% end %}
        {% rpcs << {mname, params, returns, returns_fd, timeout, rights, exact_rights} %}
      {% elsif e.name == "event" %}
        {% sig = e.args[0] %}
        {% params = sig.is_a?(Call) ? sig.args : [] of Nil %}
        {% mname = sig.is_a?(Call) ? sig.name.id : sig.id %}
        {% for p in params %}
          {% p.raise "event #{mname}: arguments must be typed (`name : Type`)" unless p.is_a?(TypeDeclaration) %}
          {% p.raise "event #{mname}: argument #{p.var} may not start with an underscore (the `_…` keys of a message are reserved)" if p.var.stringify.starts_with?("_") %}
        {% end %}
        {% events << {mname, params} %}
      {% elsif e.name == "error" %}
        {% e.raise "error: expected `error Name, field : Type, …`" unless e.args[0].is_a?(Path) %}
        {% benign = false %}
        {% if e.named_args %}
          {% for na in e.named_args %}
            {% if na.name == "benign" %}{% benign = na.value %}{% else %}{% na.raise "error #{e.args[0]}: unknown option #{na.name}" %}{% end %}
          {% end %}
        {% end %}
        {% errors << {e.args[0], e.args[1..-1], benign} %}
      {% elsif e.name == "expose_errors" %}
        {% expose = e.args.empty? || e.args[0] %}
      {% else %}
        {% e.raise "Privsep.service #{name}: unknown directive #{e.name}" %}
      {% end %}
    {% end %}

    module {{ name }}
      # The declaration this API was generated from; hashed into `API_ID`.
      API_SIGNATURE = {{ "#{name}{" + exprs.map(&.stringify).join(";") + "}" }}
      # Identifies this exact API version; both ends must agree (HELLO).
      API_ID = ::FreeBSD::Privsep.api_id(API_SIGNATURE)
      # :nodoc:
      EXPOSE_ERRORS = {{ expose }}

      {% for rpc in rpcs %}
        {% mname = rpc[0]; params = rpc[1]; returns = rpc[2] %}
        {% data_params = params.reject { |param| param.type.stringify.ends_with?("IO::FileDescriptor") } %}
        # :nodoc:
        record Rpc{{ mname.camelcase }}Request{% for p in data_params %}, {{ p.var }} : {{ p.type }}{% end %} do
          include ::FreeBSD::Privsep::Fields
        end

        # :nodoc:
        record Rpc{{ mname.camelcase }}Response{% if returns && !rpc[3] %}, value : {{ returns }}{% end %} do
          include ::FreeBSD::Privsep::Fields
        end
      {% end %}

      {% for ev in events %}
        {% data_params = ev[1].reject { |param| param.type.stringify.ends_with?("IO::FileDescriptor") } %}
        # :nodoc:
        record Rpc{{ ev[0].camelcase }}Event{% for p in data_params %}, {{ p.var }} : {{ p.type }}{% end %} do
          include ::FreeBSD::Privsep::Fields
        end
      {% end %}

      {% for err in errors %}
        # Declared remote error of `{{ name }}`; re-raised on the client.
        class {{ err[0] }} < ::FreeBSD::Privsep::RemoteError
          # :nodoc:
          record Fields{% for f in err[1] %}, {{ f.var }} : {{ f.type }}{% end %} do
            include ::FreeBSD::Privsep::Fields
          end

          {% for f in err[1] %}
            getter {{ f.var }} : {{ f.type }}
          {% end %}

          def initialize({% for f in err[1] %}@{{ f.var }} : {{ f.type }}, {% end %}message : String? = nil)
            super(message || {{ "#{name}::#{err[0]}" }}, {{ "#{name}::#{err[0]}" }})
          end

          # :nodoc:
          def __fields : Fields
            Fields.new({% for f in err[1] %}{{ f.var }}: @{{ f.var }}, {% end %})
          end

          # :nodoc:
          def self.__from_fields(f : Fields) : self
            new({% for f in err[1] %}{{ f.var }}: f.{{ f.var }}, {% end %})
          end
        end
      {% end %}

      # :nodoc:
      # Turn an `Error` frame payload into the exception to raise.
      def self.__decode_error(payload : Bytes) : ::FreeBSD::Privsep::RemoteError
        err = ::FreeBSD::Privsep::Codec.decode(payload, ::FreeBSD::Privsep::ErrorPayload)
        case err.code
        {% for err, i in errors %}
          when {{ i + 1 }}
            fields = err.fields || raise ::FreeBSD::Privsep::ProtocolError.new("error {{ err[0] }} without fields")
            {{ err[0] }}.__from_fields(::FreeBSD::Privsep::Codec.decode(fields, {{ err[0] }}::Fields))
        {% end %}
        when 0
          ::FreeBSD::Privsep::RemoteError.new(err.message, err.remote_class)
        else
          raise ::FreeBSD::Privsep::ProtocolError.new("unknown error code #{err.code}")
        end
      end

      # :nodoc:
      # Whether `ex` is a declared error marked `benign: true`: an expected
      # refusal that does not spend the peer's error budget.
      def self.__benign?(ex : Exception) : Bool
        case ex
        {% for err in errors %}
          {% if err[2] %}
            when {{ err[0] }} then true
          {% end %}
        {% end %}
        else false
        end
      end

      # :nodoc:
      # Encode an exception raised by a handler as an `Error` frame payload.
      def self.__encode_error(ex : Exception) : Bytes
        payload = case ex
                  {% for err, i in errors %}
                    when {{ err[0] }}
                      ::FreeBSD::Privsep::ErrorPayload.new(
                        code: {{ i + 1 }}_u32, remote_class: {{ "#{name}::#{err[0]}" }}, message: "",
                        fields: ::FreeBSD::Privsep::Codec.encode(ex.__fields))
                  {% end %}
                  else
                    ::FreeBSD::Privsep::ErrorPayload.new(
                      code: 0_u32, remote_class: ex.class.name,
                      message: EXPOSE_ERRORS ? (ex.message || ex.class.name) : "internal error",
                      fields: nil)
                  end
        ::FreeBSD::Privsep::Codec.encode(payload)
      end

      # Typed client for `{{ name }}`, bound to one `Privsep::Edge`.
      class Client
        getter edge : ::FreeBSD::Privsep::Edge
        {% for ev in events %}
          @on_{{ ev[0] }} : Proc({% for p in ev[1] %}{{ p.type }}, {% end %}Nil)?
        {% end %}

        def initialize(@edge : ::FreeBSD::Privsep::Edge)
          @edge.expect(API_ID)
          @edge.on_event { |op, payload, fds| __dispatch_event(op, payload, fds) }
        end

        # :nodoc:
        # Move this client to a new edge (a `restart:` process was started
        # again); registered event handlers stay.
        def __rebind(edge : ::FreeBSD::Privsep::Edge) : Nil
          @edge = edge
          edge.expect(API_ID)
          edge.on_event { |op, payload, fds| __dispatch_event(op, payload, fds) }
        end

        {% for rpc, i in rpcs %}
          {% mname = rpc[0]; params = rpc[1]; returns = rpc[2]; returns_fd = rpc[3] %}
          {% data_params = params.reject { |param| param.type.stringify.ends_with?("IO::FileDescriptor") } %}
          {% fd_params = params.select { |param| param.type.stringify.ends_with?("IO::FileDescriptor") } %}
          def {{ mname }}({% for p in params %}{{ p.var }} : {{ p.type }}, {% end %}) : {{ returns || Nil }}
            __req = Rpc{{ mname.camelcase }}Request.new({% for p in data_params %}{{ p.var }}: {{ p.var }}, {% end %})
            __payload = ::FreeBSD::Privsep::Codec.encode(__req) # may raise: before the dups
            __fds = [] of Int32
            {% for p in fd_params %}
              __fds << ::FreeBSD::Privsep.dup_fd({{ p.var }}.fd)
            {% end %}
            __frame = begin
              @edge.call({{ mname.stringify }}, __payload, __fds,
                {% if rpc[4] %}{{ rpc[4] }}{% else %}nil{% end %},
                [{% for p in fd_params %}{{ p.var.stringify }}, {% end %}] of String)
            ensure
              ::FreeBSD::Privsep.wipe(__payload) # the request may carry a Secret
            end
            begin
              if __frame.kind.error?
                __frame.close_fds if __frame.fds.size > 0
                raise ::FreeBSD::Privsep::ProtocolError.new("fds attached to an error reply") unless __frame.fds.empty?
                raise {{ name }}.__decode_error(__frame.payload)
              end
              {% if returns_fd %}
                if __frame.fds.size != 1
                  __frame.close_fds
                  raise ::FreeBSD::Privsep::ProtocolError.new("{{ mname }}: expected 1 fd in reply, got #{__frame.fds.size}")
                end
                ::FreeBSD::Privsep::Codec.decode(__frame.payload, Rpc{{ mname.camelcase }}Response)
                IO::FileDescriptor.new(handle: __frame.fds.first, blocking: true)
              {% else %}
                unless __frame.fds.empty?
                  __frame.close_fds
                  raise ::FreeBSD::Privsep::ProtocolError.new("{{ mname }}: unexpected fds in reply")
                end
                {% if returns %}
                  ::FreeBSD::Privsep::Codec.decode(__frame.payload, Rpc{{ mname.camelcase }}Response).value
                {% else %}
                  ::FreeBSD::Privsep::Codec.decode(__frame.payload, Rpc{{ mname.camelcase }}Response)
                  nil
                {% end %}
              {% end %}
            rescue __ex : ::FreeBSD::Privsep::ProtocolError
              @edge.protocol_violation!(__ex.message || "bad reply")
            ensure
              ::FreeBSD::Privsep.wipe(__frame.payload) # the reply may carry a Secret
            end
          end
        {% end %}

        {% for ev in events %}
          # Register the handler for the `{{ ev[0] }}` event (replaces any
          # earlier one). Runs in its own fiber per event.
          def on_{{ ev[0] }}(&block : {% for p, j in ev[1] %}{{ p.type }}{% if j < ev[1].size - 1 %}, {% end %}{% end %} ->) : Nil
            @on_{{ ev[0] }} = block
          end
        {% end %}

        # Connect to a service run by `Privsep::Daemon` (or any program that
        # speaks the libnv wire protocol on a `SOCK_SEQPACKET` Unix socket) at
        # `path`, and start the edge. `server_uid` refuses a daemon that does
        # not run as that user (checked with `LOCAL_PEERCRED` before any
        # message is sent). `limits` must match the daemon's.
        def self.connect(path : String, *, limits : ::FreeBSD::Privsep::Limits = ::FreeBSD::Privsep::Limits.new,
                         local : String = "client", server_uid : Int? = nil) : self
          edge = ::FreeBSD::Privsep::Daemon.connect(path, limits: limits, local: local, server_uid: server_uid)
          client = new(edge)
          edge.start
          client
        end

        # Close the underlying edge.
        def close : Nil
          @edge.close
        end

        private def __dispatch_event(op : String, payload : Bytes, fds : Array(Int32)) : Nil
          case op
          {% for ev, i in events %}
            {% data_params = ev[1].reject { |param| param.type.stringify.ends_with?("IO::FileDescriptor") } %}
            {% nfds = ev[1].size - data_params.size %}
            when {{ ev[0].stringify }}
              if fds.size != {{ nfds }}
                fds.each { |handle| LibC.close(handle) }
                raise ::FreeBSD::Privsep::ProtocolError.new("event {{ ev[0] }}: expected {{ nfds }} fds, got #{fds.size}")
              end
              __ev = begin
                ::FreeBSD::Privsep::Codec.decode(payload, Rpc{{ ev[0].camelcase }}Event)
              rescue __ex : ::FreeBSD::Privsep::ProtocolError
                fds.each { |handle| LibC.close(handle) }
                raise __ex
              end
              {% fdi = 0 %}
              if __cb = @on_{{ ev[0] }}
                {% for p in ev[1] %}{% if p.type.stringify.ends_with?("IO::FileDescriptor") %}
                  __fd{{ fdi }} = IO::FileDescriptor.new(handle: fds[{{ fdi }}], blocking: true)
                  {% fdi += 1 %}
                {% end %}{% end %}
                {% fdi = 0 %}
                begin
                  __cb.call({% for p in ev[1] %}{% if p.type.stringify.ends_with?("IO::FileDescriptor") %}__fd{{ fdi }}{% fdi += 1 %}{% else %}__ev.{{ p.var }}{% end %}, {% end %})
                ensure
                  {% fdi = 0 %}
                  {% for p in ev[1] %}{% if p.type.stringify.ends_with?("IO::FileDescriptor") %}
                    __fd{{ fdi }}.close rescue nil
                    {% fdi += 1 %}
                  {% end %}{% end %}
                end
              else
                fds.each { |handle| LibC.close(handle) }
              end
          {% end %}
          else
            fds.each { |handle| LibC.close(handle) }
            raise ::FreeBSD::Privsep::ProtocolError.new("unknown event #{op.inspect}")
          end
        end
      end

      # Server side of `{{ name }}`: subclass and implement every rpc.
      abstract class Handler < ::FreeBSD::Privsep::Dispatcher
        def api_id : UInt64
          API_ID
        end

        {% for rpc in rpcs %}
          abstract def {{ rpc[0] }}({% for p in rpc[1] %}{{ p.var }} : {{ p.type }}, {% end %}) : {{ rpc[2] || Nil }}
        {% end %}

        {% for ev, i in events %}
          {% data_params = ev[1].reject { |param| param.type.stringify.ends_with?("IO::FileDescriptor") } %}
          {% fd_params = ev[1].select { |param| param.type.stringify.ends_with?("IO::FileDescriptor") } %}
          # Send the `{{ ev[0] }}` event to every connected client.
          def emit_{{ ev[0] }}({% for p in ev[1] %}{{ p.var }} : {{ p.type }}, {% end %}) : Nil
            __payload = ::FreeBSD::Privsep::Codec.encode(Rpc{{ ev[0].camelcase }}Event.new({% for p in data_params %}{{ p.var }}: {{ p.var }}, {% end %})) # may raise: before the dups
            __fds = [{% for p in fd_params %}::FreeBSD::Privsep.dup_fd({{ p.var }}.fd), {% end %}] of Int32
            begin
              broadcast({{ ev[0].stringify }}, __payload, __fds,
                [{% for p in fd_params %}{{ p.var.stringify }}, {% end %}] of String)
            ensure
              ::FreeBSD::Privsep.wipe(__payload)
            end
          end
        {% end %}

        # :nodoc:
        def dispatch(op : String, payload : Bytes, fds : Array(Int32)) : ::FreeBSD::Privsep::Outcome
          case op
          {% for rpc, i in rpcs %}
            {% mname = rpc[0]; params = rpc[1]; returns = rpc[2]; returns_fd = rpc[3] %}
            {% data_params = params.reject { |param| param.type.stringify.ends_with?("IO::FileDescriptor") } %}
            {% nfds = params.size - data_params.size %}
            when {{ mname.stringify }}
              if fds.size != {{ nfds }}
                fds.each { |handle| LibC.close(handle) }
                raise ::FreeBSD::Privsep::ProtocolError.new("{{ mname }}: expected {{ nfds }} fds, got #{fds.size}")
              end
              __req = begin
                ::FreeBSD::Privsep::Codec.decode(payload, Rpc{{ mname.camelcase }}Request)
              rescue __ex : ::FreeBSD::Privsep::ProtocolError
                fds.each { |handle| LibC.close(handle) }
                raise __ex
              end
              {% fdi = 0 %}
              {% for p in params %}{% if p.type.stringify.ends_with?("IO::FileDescriptor") %}
                __fd{{ fdi }} = IO::FileDescriptor.new(handle: fds[{{ fdi }}], blocking: true)
                {% fdi += 1 %}
              {% end %}{% end %}
              {% fdi = 0 %}
              begin
                __result = {{ mname }}({% for p in params %}{% if p.type.stringify.ends_with?("IO::FileDescriptor") %}__fd{{ fdi }}{% fdi += 1 %}{% else %}__req.{{ p.var }}{% end %}, {% end %})
                {% if returns_fd %}
                  __out = ::FreeBSD::Privsep.dup_fd(__result.fd)
                  __result.close rescue nil # the peer gets the dup; do not leave this one to the GC
                  {% if rpc[5] %}
                    begin
                      ::FreeBSD::Privsep.limit_fd(__out, {{ rpc[5] }}, {{ rpc[6] }})
                    rescue __ex
                      LibC.close(__out)
                      raise __ex
                    end
                  {% end %}
                  ::FreeBSD::Privsep::Outcome.new(::FreeBSD::Privsep::FrameKind::Reply,
                    ::FreeBSD::Privsep::Codec.encode(Rpc{{ mname.camelcase }}Response.new), [__out], ["value"])
                {% elsif returns %}
                  ::FreeBSD::Privsep::Outcome.new(::FreeBSD::Privsep::FrameKind::Reply,
                    ::FreeBSD::Privsep::Codec.encode(Rpc{{ mname.camelcase }}Response.new(value: __result)))
                {% else %}
                  ::FreeBSD::Privsep::Outcome.new(::FreeBSD::Privsep::FrameKind::Reply,
                    ::FreeBSD::Privsep::Codec.encode(Rpc{{ mname.camelcase }}Response.new))
                {% end %}
              rescue __ex
                # Anything the handler raises is the handler's failure, never
                # a protocol violation by the peer: answer with an Error frame.
                ::FreeBSD::Privsep::Outcome.new(::FreeBSD::Privsep::FrameKind::Error, {{ name }}.__encode_error(__ex),
                  benign: {{ name }}.__benign?(__ex))
              ensure
                # Descriptors received with the request are closed when the
                # handler returns (dup them to keep one): waiting for the GC
                # would let a client exhaust the server's descriptor table.
                {% fdi = 0 %}
                {% for p in params %}{% if p.type.stringify.ends_with?("IO::FileDescriptor") %}
                  __fd{{ fdi }}.close rescue nil
                  {% fdi += 1 %}
                {% end %}{% end %}
              end
          {% end %}
          else
            fds.each { |handle| LibC.close(handle) }
            raise ::FreeBSD::Privsep::ProtocolError.new("unknown op #{op.inspect}")
          end
        end
      end
    end
  end
end
