require "socket"
require "../casper"
require "./edge"
require "./runtime"
require "./spawner"

module FreeBSD::Privsep
  # Runtime of a process graph declared in `FreeBSD::Sandbox.define`
  # (`process` / `serves` / `talks_to`). The `define` macro generates the
  # calls; nothing here is meant to be called by hand.
  #
  # Lifecycle:
  #
  # 1. **Pre-runtime** (a `Crystal.main_user_code` override, before
  #    `__crystal_main`): one `socketpair(AF_UNIX, SOCK_SEQPACKET)` per pair
  #    of processes that talk (plus main↔child for every child, the
  #    supervision channel), then one `pdfork` per child. Each process keeps
  #    exactly its own ends and closes the rest — a child cannot reach a
  #    process it has no declared edge to.
  # 2. **Post-runtime**: every process runs its own sandbox directives (Casper
  #    services, `open`, `harden`, privdrop, `cap_enter`), then wraps its
  #    socket ends in `Edge`s and starts them. Children then serve until the
  #    group goes down; main continues into the program body.
  # 3. **Failure** — fail closed and fail fast:
  #    * a trap in a child is reported to main over the control channel, then
  #      the child exits 70;
  #    * any EOF in a child (a peer died) exits the child (69);
  #    * main, on a trap report, its own trap, or any child edge reaching
  #      EOF, logs (and audits, if `audit_helper` is declared), `pdkill`s
  #      every child and exits (70 trap / 69 peer gone).
  #    An outside supervisor (rc.d, daemon(8)) restarts the program.
  # 4. **Restartable processes** (`process :web, restart: :on_failure`): the
  #    one exception to "any child lost stops the group". Main keeps running
  #    when such a child traps or dies, reaps it, reports it to `Graph.on_exit`
  #    and starts it again after a backoff. A respawn happens in a running
  #    process, where a plain fork would inherit the event loop, so the child
  #    is **re-executed**: a privileged *spawner* process (see `Spawner`),
  #    forked before anything else while the program still has the rights it
  #    was started with, `pdfork`s and `execve`s the program with the same
  #    arguments and `FREEBSD_PRIVSEP_RESPAWN=name:pair:side`; the child's end
  #    of its main edge is inherited as descriptor 3 and main gets the process
  #    descriptor and its own end. Main can therefore stay sandboxed and
  #    unprivileged. A fresh image also means fresh ASLR and no state of main.
  #    Such a process may only have edges to main (checked when compiling).
  module Graph
    # Control message op: a child reports a trap to main.
    CONTROL_TRAP = "trap"

    # Control message op: main hands a process the descriptor of a new edge
    # to a restartable peer (or, for the restartable process, to one of its
    # peers).
    CONTROL_EDGE = "edge"

    # :nodoc:
    record EdgeGrant, peer : String do
      include ::FreeBSD::NVList::Serializable
    end

    # :nodoc:
    record TrapReport, process : String, peer : String, reason : String, kind : UInt32 do
      include ::FreeBSD::NVList::Serializable
    end

    # What happens when a `restart:` process ends.
    enum Restart
      # Only a non-zero exit, a signal or a trap restarts the process.
      OnFailure
      # Every end restarts the process.
      Always
    end

    # Reported to `Graph.on_exit` each time a restartable process ends.
    # *restart_in* is nil when it will not be started again.
    record ChildExit, process : String, status : ::Process::Status?, trapped : Bool,
      reason : String, restart_in : Time::Span?

    # :nodoc:
    class RestartSpec
      getter name : String
      getter pair_index : Int32
      getter spawner_index : Int32
      getter child_side : Int32
      getter policy : Restart
      getter min : Time::Span
      getter max : Time::Span
      getter build : Proc(UNIXSocket, Nil)
      property? running = false
      property started_at = Time.instant
      property next_delay : Time::Span
      property edge : Edge? = nil

      def initialize(@name, @pair_index, @spawner_index, @child_side, @policy, @min, @max, @build)
        @next_delay = @min
      end
    end

    # The descriptor a re-executed child finds its edge to main on.
    RESPAWN_FD  = 3
    ENV_RESPAWN = "FREEBSD_PRIVSEP_RESPAWN"

    # Pre-runtime state — see the NOTE in runtime.cr: nil-initialized and
    # lazily allocated so it can be touched before `__crystal_main`.
    @@fds : Array(Int32)? = nil
    @@pds : Array(::FreeBSD::Capsicum::ProcessDescriptor)? = nil
    @@main_edges : Array(Edge)? = nil
    @@audit : Proc(TrapEvent, Nil)? = nil
    @@failing = false
    @@specs : Hash(String, RestartSpec)? = nil
    @@named_pds : Array({String, ::FreeBSD::Capsicum::ProcessDescriptor})? = nil
    @@exit_handler : Proc(ChildExit, Nil)? = nil
    @@dynamic_peers : Hash(String, Array(String))? = nil
    @@dynamic_builders : Hash(String, Proc(UNIXSocket, Nil))? = nil
    @@dynamic_expected = 0
    @@dynamic_seen = Set(String).new
    @@dynamic_ready = Channel(Nil).new(1)

    # :nodoc:
    # Main: the peers (not restartable) the restartable process *name* has
    # edges to; they are made on every start (`connect_dynamic`).
    def self.declare_dynamic(name : String, peers : Array(String)) : Nil
      (@@dynamic_peers ||= {} of String => Array(String))[name] = peers
    end

    # :nodoc:
    # A process: how to build the edge to *peer* from the socket main hands
    # over (the generated code wraps handler, client and edge policy).
    def self.register_dynamic(peer : String, builder : Proc(UNIXSocket, Nil)) : Nil
      (@@dynamic_builders ||= {} of String => Proc(UNIXSocket, Nil))[peer] = builder
    end

    # :nodoc:
    # A restartable process: how many dynamic edges `await_dynamic` waits for.
    def self.expect_dynamic(count : Int32) : Nil
      @@dynamic_expected = count
    end

    # :nodoc:
    # A restartable process: blocks until every dynamic edge arrived.
    def self.await_dynamic : Nil
      @@dynamic_ready.receive if @@dynamic_expected > 0 && @@dynamic_seen.size < @@dynamic_expected
    end

    private def self.accept_dynamic(op : String, payload : Bytes, fds : Array(Int32)) : Nil
      begin
        raise ProtocolError.new("unknown control op #{op}") unless op == CONTROL_EDGE && fds.size == 1
        peer = Codec.decode(payload, EdgeGrant).peer
        builder = @@dynamic_builders.try(&.[peer]?) || raise ProtocolError.new("edge for undeclared peer")
      rescue ex
        fds.each { |handle| LibC.close(handle) }
        raise ex
      end
      socket = UNIXSocket.new(fd: fds[0], type: Socket::Type::SEQPACKET)
      Socket.set_blocking(fds[0], false)
      builder.call(socket)
      if @@dynamic_seen.add?(peer) && @@dynamic_seen.size == @@dynamic_expected
        @@dynamic_ready.send(nil)
      end
    end

    # :nodoc:
    # Main: (re)connect every restartable process to its non-restartable
    # peers: one socket pair per peer, one end to each side.
    def self.connect_all_dynamic : Nil
      @@dynamic_peers.try &.each_key { |name| connect_dynamic(name) }
    end

    # :nodoc:
    def self.connect_dynamic(name : String) : Nil
      peers = @@dynamic_peers.try(&.[name]?) || return
      spec = specs[name]
      peers.each do |peer|
        peer_edge = main_edges.find { |edge| edge.peer == peer } || next
        own_edge = spec.edge || return
        a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
        begin
          peer_edge.send_control(CONTROL_EDGE, Codec.encode(EdgeGrant.new(name)), [Privsep.dup_fd(a.fd)])
          own_edge.send_control(CONTROL_EDGE, Codec.encode(EdgeGrant.new(peer)), [Privsep.dup_fd(b.fd)])
        rescue ::FreeBSD::Privsep::Error | IO::Error
          # a lost process is handled by its own supervision (restart or fail)
        ensure
          a.close
          b.close
        end
      end
    end

    # :nodoc:
    def self.specs : Hash(String, RestartSpec)
      @@specs ||= {} of String => RestartSpec
    end

    # :nodoc:
    # (An array, not a Hash: `fork_child` fills it before the runtime exists,
    # and a Hash built then would hash with a seed the runtime replaces.)
    def self.named_pds : Array({String, ::FreeBSD::Capsicum::ProcessDescriptor})
      @@named_pds ||= [] of {String, ::FreeBSD::Capsicum::ProcessDescriptor}
    end

    private def self.take_pd(name : String) : ::FreeBSD::Capsicum::ProcessDescriptor?
      index = named_pds.index { |entry| entry[0] == name }
      index ? named_pds.delete_at(index)[1] : nil
    end

    # :nodoc:
    def self.fds : Array(Int32)
      @@fds ||= [] of Int32
    end

    # :nodoc:
    def self.pds : Array(::FreeBSD::Capsicum::ProcessDescriptor)
      @@pds ||= [] of ::FreeBSD::Capsicum::ProcessDescriptor
    end

    # :nodoc:
    def self.main_edges : Array(Edge)
      @@main_edges ||= [] of Edge
    end

    # :nodoc:
    # Create `count` seqpacket socketpairs (pre-runtime: raw syscalls, no
    # event loop). Pair `i` uses `fds[2i]` for its first and `fds[2i+1]`
    # for its second member.
    def self.create_pairs(count : Int32) : Nil
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        count.times do
          pair = uninitialized LibC::Int[2]
          if LibC.socketpair(LibC::AF_UNIX, LibC::SOCK_SEQPACKET | LibC::SOCK_CLOEXEC, 0, pair) != 0
            raise ::FreeBSD::Capsicum::Error.from_errno("socketpair")
          end
          fds << pair[0] << pair[1]
        end
      {% end %}
    end

    # :nodoc:
    # Fork the child `name`. The block (the runtime boot, `previous_def`)
    # runs in the child after it dropped every fd that is not its own.
    def self.fork_child(name : String, pairs, & : ->) : Nil
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        pd = ::FreeBSD::Capsicum.pdfork do
          ::FreeBSD::Privsep.process_name = name
          ::FreeBSD::Casper::Helper.detach!
          Spawner.close_in_child
          @@pds.try &.each(&.close)
          @@pds.try &.clear
          keep_only(name, pairs)
          {% if flag?(:freebsd) %}
            LibC.setproctitle("%s", name.to_unsafe) # "<progname>: <name>", like libcasper
          {% end %}
          yield
          0
        end
        pds << pd
        named_pds << {name, pd}
      {% end %}
    end

    # :nodoc:
    # Pre-runtime, first frame of a re-executed child (`Graph` doc, item 4):
    # adopt the identity and the edge descriptor main passed, so the rest of
    # the `main_user_code` chain sees an ordinary graph child. A no-op in
    # every other process.
    def self.adopt_respawn!(pair_count : Int32) : Nil
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        ptr = LibC.getenv(ENV_RESPAWN)
        return if ptr.null?
        parts = String.new(ptr).split(':')
        LibC.unsetenv(ENV_RESPAWN)
        # A launcher that sets the variable without handing over the edge
        # (descriptor 3) is a mistake: do not boot as a half-wired child.
        if parts.size != 3 || LibC.fcntl(RESPAWN_FD, LibC::F_GETFD) < 0
          LibC.write(2, "privsep: bad respawn environment\n".to_unsafe, 33)
          LibC._exit(70)
        end
        fds.clear
        (2 * pair_count).times { fds << -1 }
        fds[2 * parts[1].to_i + parts[2].to_i] = RESPAWN_FD
        # CLOEXEC keeps it out of the inherited-descriptor snapshot.
        LibC.fcntl(RESPAWN_FD, LibC::F_SETFD, LibC::FD_CLOEXEC)
        ::FreeBSD::Privsep.process_name = parts[0]
        ::FreeBSD::Casper::Helper.detach!
        {% if flag?(:freebsd) %}
          LibC.setproctitle("%s", parts[0].to_unsafe) # "<progname>: <name>", like fork_child
        {% end %}
      {% end %}
    end

    # Run *block* with every `ChildExit` of a `restart:` process, after the
    # process was reaped and before it is started again. Without a handler
    # the event is logged to STDERR.
    def self.on_exit(&block : ChildExit ->) : Nil
      @@exit_handler = block
    end

    # :nodoc:
    # Main: declare *name* restartable. *build* wraps main's end of the
    # edge to it (handlers, client rebinding, `attach_restartable`, start);
    # it runs once now and once per respawn.
    def self.register_restart(name : String, pair_index : Int32, spawner_index : Int32, child_side : Int32,
                              policy : Restart, min : Time::Span, max : Time::Span,
                              build : Proc(UNIXSocket, Nil)) : Nil
      specs[name] = RestartSpec.new(name, pair_index, spawner_index, child_side, policy, min, max, build)
    end

    # :nodoc:
    # Main: supervise the edge to a restartable child: its trap, EOF and
    # trap reports restart it instead of stopping the group.
    def self.attach_restartable(name : String, edge : Edge) : Nil
      spec = specs[name]
      spec.edge = edge
      spec.running = true
      spec.started_at = Time.instant
      edge.on_trap { |event| child_down(spec, true, event.reason) }
      edge.on_peer_gone { |event| child_down(spec, false, event.reason) }
      edge.on_control do |op, payload|
        raise ProtocolError.new("unknown control op #{op}") unless op == CONTROL_TRAP
        report = Codec.decode(payload, TrapReport)
        child_down(spec, true, sanitize(report.reason, MAX_REASON))
      end
    end

    private def self.child_down(spec : RestartSpec, trapped : Bool, reason : String) : Nil
      return if @@failing || !spec.running?
      spec.running = false
      ::FreeBSD::Privsep.mark_restarting(spec.name, true)
      spawn { restart_child(spec, trapped, reason) }
    end

    # Kill (when *kill*) and reap the process descriptor of *name*.
    private def self.reap(name : String, kill : Bool) : ::Process::Status?
      pd = take_pd(name) || return
      status = nil
      begin
        pd.kill(Signal::KILL) if kill
        status = pd.wait(kill ? 5.seconds : 1.second)
        if status.nil?
          pd.kill(Signal::KILL)
          status = pd.wait(5.seconds)
        end
      rescue
        # already gone
      end
      pd.close
      pds.delete(pd)
      status
    end

    private def self.restart_child(spec : RestartSpec, trapped : Bool, reason : String) : Nil
      spec.edge.try &.close
      status = reap(spec.name, trapped)
      uptime = Time.instant - spec.started_at
      delay = uptime >= spec.max ? spec.min : spec.next_delay
      again = spec.policy.always? || trapped || !(status.try(&.success?) || false)
      emit_exit(ChildExit.new(spec.name, status, trapped, reason, again ? delay : nil))
      unless again
        ::FreeBSD::Privsep.mark_restarting(spec.name, false)
        return
      end
      loop do
        spec.next_delay = {delay * 2, spec.max}.min
        sleep delay
        return if @@failing
        begin
          spawn_exec(spec)
          return
        rescue ex : SpawnerGoneError
          # Nothing can start a process any more: fail closed like any lost peer.
          fail!(TrapEvent.new(::FreeBSD::Privsep.process_name, "spawner", ex.message || "gone", TrapKind::PeerGone), 69)
        rescue ex
          STDERR.puts "privsep[#{::FreeBSD::Privsep.process_name}]: cannot restart #{spec.name}: #{ex.message}"
          delay = spec.next_delay
        end
      end
    end

    private def self.emit_exit(event : ChildExit) : Nil
      if handler = @@exit_handler
        handler.call(event) rescue nil
      else
        how = event.status.try(&.to_s) || "unknown status"
        next_step = event.restart_in ? "restarting in #{event.restart_in}" : "not restarted"
        STDERR.puts "privsep[#{::FreeBSD::Privsep.process_name}]: process #{event.process} ended (#{how}#{event.trapped ? ", trapped: #{event.reason}" : ""}); #{next_step}"
      end
    end

    # Start *spec*'s process again through the spawner (see `Spawner`) and
    # wire the edge to it.
    private def self.spawn_exec(spec : RestartSpec) : Nil
      pd, sock = Spawner.request(spec.spawner_index)
      pds << pd
      named_pds << {spec.name, pd}
      spec.build.call(sock)
      connect_dynamic(spec.name)
      ::FreeBSD::Privsep.mark_restarting(spec.name, false)
    end

    # :nodoc:
    # The code of a `run` block returned: the process is done (exit status 0).
    def self.run_done : NoReturn
      flush_and_exit(0, nil)
    end

    # :nodoc:
    # Close every pair end not owned by `name`.
    def self.keep_only(name : String, pairs) : Nil
      pairs.each_with_index do |pair, i|
        a, b = pair
        if a == name
          close_fd(2 * i + 1)
        elsif b == name
          close_fd(2 * i)
        else
          close_fd(2 * i)
          close_fd(2 * i + 1)
        end
      end
    end

    private def self.close_fd(index : Int32) : Nil
      fd = fds[index]
      return if fd < 0
      LibC.close(fd)
      fds[index] = -1
    end

    # :nodoc:
    # This process's end of pair `index` as a seqpacket `UNIXSocket`.
    def self.socket(index : Int32, side : Int32) : UNIXSocket
      fd = fds[2 * index + side]
      raise Error.new("privsep pair #{index} side #{side} not owned by #{Privsep.process_name}") if fd < 0
      fds[2 * index + side] = -1
      sock = UNIXSocket.new(fd: fd, type: Socket::Type::SEQPACKET)
      Socket.set_blocking(fd, false)
      sock
    end

    # :nodoc:
    # Main: install the supervisor (fail closed / fail fast) handlers.
    # `edges` are main's edges to its children (the control channels).
    def self.supervise_main(edges : Array(Edge)) : Nil
      main_edges.concat(edges)
      Privsep.on_trap { |event| fail!(event, 70) }
      Privsep.on_peer_gone { |event| fail!(event, 69) }
      edges.each do |edge|
        edge.on_control do |op, payload|
          raise ProtocolError.new("unknown control op #{op}") unless op == CONTROL_TRAP
          report = Codec.decode(payload, TrapReport)
          kind = TrapKind.from_value?(report.kind.to_i64) || TrapKind::Violation
          # The child chooses these strings: attribute the report to the edge
          # it arrived on (not to the name it claims) and keep log injection
          # and oversize text out of main's log and audit record.
          fail!(TrapEvent.new(edge.peer, sanitize(report.peer, MAX_PEER), sanitize(report.reason, MAX_REASON), kind), 70)
        end
      end
    end

    # Longest `peer` / `reason` text of a child's trap report that is logged.
    MAX_PEER   =  64
    MAX_REASON = 256

    # :nodoc:
    # Replaces control characters (newlines, escapes) and truncates to *max*
    # characters, marking the cut.
    def self.sanitize(text : String, max : Int32) : String
      clean = text.scrub.gsub(/[[:cntrl:]]/, "?")
      clean.size > max ? "#{clean[0, max]}..." : clean
    end

    # :nodoc:
    # Child: report traps to main, exit on any peer loss.
    def self.supervise_child(main_edge : Edge) : Nil
      main_edge.on_control_fd { |op, payload, fds| accept_dynamic(op, payload, fds) }
      Privsep.on_trap do |event|
        begin
          report = TrapReport.new(event.process, event.peer, event.reason, event.kind.value.to_u32)
          main_edge.send_control(CONTROL_TRAP, Codec.encode(report)) unless main_edge.closed?
        rescue
          # main is gone or the edge broke: exiting is all that is left
        end
        flush_and_exit(70, "privsep[#{event.process}]: trap (#{event.kind.to_s.downcase}) peer=#{event.peer}: #{event.reason}")
      end
      Privsep.on_peer_gone do |event|
        flush_and_exit(69, "privsep[#{event.process}]: peer #{event.peer} gone (#{event.reason}), exiting")
      end
    end

    # :nodoc:
    # Child: park the main fiber forever; edges serve in their own fibers and
    # the supervisor handlers end the process.
    def self.serve_forever : NoReturn
      sleep
      LibC._exit(0)
    end

    # Install an audit sink for security events in main (generated when the
    # program declares `audit_helper`).
    def self.on_audit(&block : TrapEvent ->) : Nil
      @@audit = block
    end

    # :nodoc:
    # Main: log, audit, kill every child, exit.
    def self.fail!(event : TrapEvent, code : Int32) : NoReturn
      if @@failing
        # Re-entered (e.g. a second edge reporting while we tear down).
        flush_and_exit(code, nil)
      end
      @@failing = true
      what = event.kind.peer_gone? ? "peer #{event.peer} gone (#{event.reason})" : "trap (#{event.kind.to_s.downcase}) peer=#{event.peer}: #{event.reason}"
      STDERR.puts "privsep[#{Privsep.process_name}]: #{event.process} reports #{what}; shutting down process group"
      begin
        @@audit.try &.call(event)
      rescue
        # auditing must never keep a compromised group alive
      end
      pds.each do |descriptor|
        descriptor.kill(Signal::KILL) rescue nil
      end
      flush_and_exit(code, nil)
    end

    private def self.flush_and_exit(code : Int32, message : String?) : NoReturn
      STDERR.puts message if message
      STDOUT.flush rescue nil
      STDERR.flush rescue nil
      LibC._exit(code)
    end
  end
end
