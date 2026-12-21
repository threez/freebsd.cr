require "socket"
require "../casper"
require "./edge"
require "./runtime"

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
  module Graph
    # Control message op: a child reports a trap to main.
    CONTROL_TRAP = "trap"

    # :nodoc:
    record TrapReport, process : String, peer : String, reason : String, kind : UInt32 do
      include ::FreeBSD::NVList::Serializable
    end

    # Pre-runtime state — see the NOTE in runtime.cr: nil-initialized and
    # lazily allocated so it can be touched before `__crystal_main`.
    @@fds : Array(Int32)? = nil
    @@pds : Array(::FreeBSD::Capsicum::ProcessDescriptor)? = nil
    @@main_edges : Array(Edge)? = nil
    @@audit : Proc(TrapEvent, Nil)? = nil
    @@failing = false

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
          @@pds.try &.each(&.close)
          @@pds.try &.clear
          keep_only(name, pairs)
          {% if flag?(:freebsd) %}
            title = "#{String.new(LibC.getprogname)}.#{name}"
            LibC.setproctitle("- %s", title.to_unsafe)
          {% end %}
          yield
          0
        end
        pds << pd
      {% end %}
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
