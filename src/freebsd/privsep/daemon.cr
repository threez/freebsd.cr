require "socket"
require "../safe_fs"
require "./edge"
require "./allow"
require "./peer"

module FreeBSD::Privsep
  # Runs a `Privsep.service` as a standalone daemon on a Unix socket: a
  # `SOCK_SEQPACKET` socket anyone allowed can connect to, one `Edge` per
  # client, the libnv wire format (so a C client can use `nvlist_xfer(3)`).
  #
  # ```
  # FreeBSD::Privsep::Daemon.run(KMS, -> { MyKMS.new },
  #   socket: "/var/run/kms/kms.sock", mode: 0o660,
  #   allow_uids: [0], allow_gids: [kms_group],
  #   limits: FreeBSD::Privsep::Limits.new(rate: 100))
  #
  # client = KMS::Client.connect("/var/run/kms/kms.sock", server_uid: 0)
  # ```
  #
  # **Who may connect** is decided from the kernel's view of the peer
  # (`LOCAL_PEERCRED`: uid and groups of the process that called `connect`),
  # *before* a handshake, a handler or an edge exists: a refused peer is
  # closed without a byte read from it. A client is allowed when its uid is in
  # `allow_uids` or any of its groups (up to 16) is in `allow_gids`; naming
  # neither is an `ArgumentError` (a daemon nobody can use is a mistake, not
  # a configuration). The file mode of the socket is a second layer, not
  # the only one.
  #
  # **The socket is created safely** (same rules as `SafeFS`):
  #
  # * the directory is opened with `O_DIRECTORY | O_NOFOLLOW` and must be
  #   owned by root or by the daemon's own effective uid and not writable by
  #   group or others (`InsecureDirectoryError`) — a world-writable
  #   directory (`/tmp`) is refused, because anyone there could replace the
  #   socket;
  # * binding and connecting use `bindat(2)`/`connectat(2)` on that
  #   directory descriptor, with a bare file name: no path is walked, no
  #   symlink is followed;
  # * an existing name is removed only if it is a *socket* (not a symlink or
  #   file) owned by root or us **and** nobody answers on it (a live daemon
  #   is `AlreadyRunningError`, never replaced);
  # * the socket is created with the requested `mode` (the umask is set for
  #   the call), checked after creation, and removed again on `#stop` — only
  #   if it is still the very same inode.
  #
  # **Clients are independent.** Each has its own `Edge`, `Guard` and
  # `Limits`, and its own handler (`factory` is called per client; return one
  # shared object if events should reach every client). A client that breaks
  # the protocol or exceeds its budget is trapped — *its* connection is
  # closed and logged; the daemon (and every other client) goes on. At most
  # `max_clients` are served at once; more are closed on accept.
  #
  # `#stop` (or SIGINT/SIGTERM under `Daemon.run`) closes the listener and
  # all clients and removes the socket.
  #
  # The daemon does not enter capability mode by itself: the process that
  # calls `run` decides (privilege drop, `Capsicum.sandbox!` after `start`
  # works for already-connected clients only, since accepting needs no path
  # but `bindat` for a restart does).
  class Daemon
    class InsecureDirectoryError < Error
    end

    class AlreadyRunningError < Error
    end

    # Credentials of the peer of a connected socket (see `Privsep.peer_credentials`).
    alias Peer = PeerCredentials

    getter path : String
    getter name : String
    getter limits : Limits
    getter max_clients : Int32

    # Peers refused since the start (not allowed, over `max_clients`).
    getter refused = 0

    @server : UNIXServer?
    @dirfd = -1
    @file_name : String
    @mode : Int32
    @uids : Allow(UInt32)
    @gids : Allow(UInt32)
    @factory : Proc(Edge, Dispatcher)
    @edges = [] of Edge
    @stopped = false
    @done = Channel(Nil).new
    @socket_id : {UInt64, UInt64}? = nil
    @log : IO?

    # `api` is the module a `Privsep.service` declared (its `API_ID` is checked
    # against every handler `factory` returns). `factory` is called once per
    # accepted client and returns that client's handler: a `-> { Handler.new }`
    # proc, or `->(edge : Privsep::Edge) { Handler.new(edge) }` when the
    # handler needs to know its client (`edge.credentials`, `edge.peer`).
    # `Dispatcher#on_edge_closed` runs when that client is gone. Per-client
    # state is bounded by `max_clients`.
    def self.new(api : A.class, factory : Proc(R), *, socket : String, mode : Int = 0o600,
                 allow_uids : Enumerable(Int)? = nil, allow_gids : Enumerable(Int)? = nil,
                 limits : Limits = Limits.new, max_clients : Int = 32, name : String = "daemon",
                 log : IO? = STDERR) : self forall A, R
      proc = ->(_edge : Edge) { factory.call.as(Dispatcher) }
      new(A::API_ID, proc, socket, mode.to_i, allow_uids, allow_gids, limits, max_clients.to_i, name, log)
    end

    # :ditto:
    def self.new(api : A.class, factory : Proc(Edge, R), *, socket : String, mode : Int = 0o600,
                 allow_uids : Enumerable(Int)? = nil, allow_gids : Enumerable(Int)? = nil,
                 limits : Limits = Limits.new, max_clients : Int = 32, name : String = "daemon",
                 log : IO? = STDERR) : self forall A, R
      proc = ->(edge : Edge) { factory.call(edge).as(Dispatcher) }
      new(A::API_ID, proc, socket, mode.to_i, allow_uids, allow_gids, limits, max_clients.to_i, name, log)
    end

    # Same, with the handler built by the block (which may take the client's
    # edge as its argument).
    def self.new(api : A.class, *, socket : String, mode : Int = 0o600,
                 allow_uids : Enumerable(Int)? = nil, allow_gids : Enumerable(Int)? = nil,
                 limits : Limits = Limits.new, max_clients : Int = 32, name : String = "daemon",
                 log : IO? = STDERR, &factory : Edge -> Dispatcher) : self forall A
      new(A::API_ID, factory, socket, mode.to_i, allow_uids, allow_gids, limits, max_clients.to_i, name, log)
    end

    # Create the daemon, start it and block until it is stopped (SIGINT or
    # SIGTERM stop it unless `trap_signals: false`).
    def self.run(api : A.class, factory : F, *, trap_signals : Bool = true, **options) : Nil forall A, F
      daemon = new(api, factory, **options)
      daemon.start
      daemon.run(trap_signals)
    end

    # Same, with the handler built by the block.
    def self.run(api : A.class, *, trap_signals : Bool = true, **options, &factory : Edge -> Dispatcher) : Nil forall A
      daemon = new(api, **options, &factory)
      daemon.start
      daemon.run(trap_signals)
    end

    # :nodoc:
    # ameba:disable Metrics/CyclomaticComplexity
    def initialize(@api_id : UInt64, @factory : Proc(Edge, Dispatcher), socket : String, @mode : Int32,
                   allow_uids : Enumerable(Int)?, allow_gids : Enumerable(Int)?, @limits : Limits,
                   @max_clients : Int32, @name : String, @log : IO?)
      @uids = Allow(UInt32).of(allow_uids.try(&.map(&.to_u32)) || [] of UInt32)
      @gids = Allow(UInt32).of(allow_gids.try(&.map(&.to_u32)) || [] of UInt32)
      if @uids.empty? && @gids.empty?
        raise ArgumentError.new("Daemon needs allow_uids and/or allow_gids: a daemon nobody may connect to is a mistake")
      end
      raise ArgumentError.new("mode #{@mode.to_s(8)} is not a file mode") if @mode & ~0o666 != 0 || @mode == 0
      raise ArgumentError.new("max_clients must be positive") unless @max_clients > 0
      raise ArgumentError.new("socket path is empty") if socket.empty?
      @path = socket
      @file_name = File.basename(socket)
      if @file_name.empty? || @file_name.in?(".", "..") || @file_name.includes?('/') || @file_name.byte_index(0_u8) || @file_name.bytesize >= 104
        raise ArgumentError.new("#{socket.inspect} has no usable file name")
      end
    end

    # Clients connected right now.
    def clients : Int32
      @edges.size
    end

    def stopped? : Bool
      @stopped
    end

    # Create the socket and start accepting in a fiber. Raises
    # `InsecureDirectoryError` / `AlreadyRunningError` / `SafeFS::Error`
    # without leaving anything behind.
    def start : self
      {% if flag?(:freebsd) %}
        raise Error.new("daemon already started") if @server
        dirfd = SafeFS.open_dir(File.dirname(@path), nofollow: true)
        begin
          check_directory(dirfd)
          clear_stale(dirfd)
          server = bind_socket(dirfd)
        rescue ex
          LibC.close(dirfd)
          raise ex
        end
        @dirfd = dirfd
        @server = server
        spawn(name: "privsep daemon #{@name} accept") { accept_loop(server) }
        self
      {% else %}
        raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
      {% end %}
    end

    # Block until `#stop`. With `trap_signals`, SIGINT and SIGTERM call it.
    def run(trap_signals : Bool = true) : Nil
      if trap_signals
        [Signal::INT, Signal::TERM].each { |signal| signal.trap { stop } }
      end
      @done.receive?
      if trap_signals
        [Signal::INT, Signal::TERM].each(&.reset)
      end
    end

    # Close the listener and every client, remove the socket.
    def stop : Nil
      return if @stopped
      @stopped = true
      @server.try(&.close)
      @edges.dup.each(&.close)
      remove_socket
      LibC.close(@dirfd) if @dirfd >= 0
      @dirfd = -1
      @done.close
    end

    # Credentials of the peer of a connected Unix socket (`LOCAL_PEERCRED`).
    def self.peer_credentials(socket : Socket) : Peer
      Privsep.peer_credentials(socket)
    end

    # Connect to a daemon at `path` and return the edge (not started: build the
    # client with it, then `#start`; `Api::Client.connect` does that).
    # `server_uid` refuses a daemon that does not run as that user.
    #
    # The edge does not take part in the "exit on peer loss" rule of graph
    # edges (`Privsep.on_peer_gone`, the supervisor of a graph child): the
    # program chose to open it and can open it again. When the daemon goes
    # away, or breaks the protocol, the edge is closed, pending and later
    # calls raise `PeerGoneError`, and `Edge#on_close` runs; the process keeps
    # going. Replace that with `Edge#on_peer_gone` / `#on_trap` if needed.
    def self.connect(path : String, *, limits : Limits = Limits.new, local : String = "client",
                     server_uid : Int? = nil) : Edge
      socket = UNIXSocket.new(path, Socket::Type::SEQPACKET)
      if server_uid
        peer = peer_credentials(socket)
        unless peer.uid == server_uid.to_u32
          socket.close
          raise Error.new("the daemon at #{path} runs as uid #{peer.uid}, not #{server_uid}")
        end
      end
      edge = Edge.new(socket, peer: "daemon", local: local, limits: limits, any_peer: true)
      edge.on_peer_gone { |event| STDERR.puts "privsep[#{event.process}]: daemon connection closed (#{event.reason})" }
      edge.on_trap { |event| STDERR.puts "privsep[#{event.process}]: daemon connection closed (#{event.kind.to_s.downcase}): #{event.reason}" }
      edge
    end

    # Whether the kernel's view of `peer` passes the allow-lists.
    def allowed?(peer : Peer) : Bool
      @uids.allows?(peer.uid) || peer.gids.any? { |gid| @gids.allows?(gid) }
    end

    {% if flag?(:freebsd) %}
      # The directory must be ours or root's and closed to group and others.
      private def check_directory(dirfd : Int32) : Nil
        stat = uninitialized LibC::Stat
        raise SafeFS::Error.new("fstat #{File.dirname(@path)}", Errno.value) if LibC.fstat(dirfd, pointerof(stat)) != 0
        unless trusted_owner?(stat.st_uid)
          raise InsecureDirectoryError.new("#{File.dirname(@path)} is owned by uid #{stat.st_uid}, not root or the daemon's user")
        end
        unless SafeFS.directory?(stat)
          raise InsecureDirectoryError.new("#{File.dirname(@path)} is not a directory")
        end
        if stat.st_mode & 0o022 != 0
          raise InsecureDirectoryError.new("#{File.dirname(@path)} is writable by group or others (mode #{(stat.st_mode & 0o7777).to_s(8)})")
        end
      end

      private def trusted_owner?(uid : UInt32) : Bool
        uid == 0 || uid == LibPrivsep.geteuid
      end

      # An existing name must be a dead socket of ours or root's: remove it.
      private def clear_stale(dirfd : Int32) : Nil
        stat = SafeFS.lstat(dirfd, @file_name)
        return unless stat
        unless (stat.st_mode & LibC::S_IFMT) == LibC::S_IFSOCK
          raise InsecureDirectoryError.new("#{@path} exists and is not a socket")
        end
        unless trusted_owner?(stat.st_uid)
          raise InsecureDirectoryError.new("#{@path} is a socket of uid #{stat.st_uid}")
        end
        raise AlreadyRunningError.new("#{@path} is served by another process") if answers?(dirfd)
        if SafeFS::LibSafeFS.unlinkat(dirfd, @file_name, 0) != 0 && !Errno.value.enoent?
          raise SafeFS::Error.new("remove stale #{@path}", Errno.value)
        end
      end

      # Does anything accept connections on the name? (`connectat`: nothing is
      # resolved but the one name.)
      private def answers?(dirfd : Int32) : Bool
        probe = LibC.socket(LibC::AF_UNIX, LibC::SOCK_SEQPACKET | LibC::SOCK_CLOEXEC, 0)
        raise SafeFS::Error.new("socket", Errno.value) if probe < 0
        begin
          addr = sockaddr
          if LibPrivsep.connectat(dirfd, probe, pointerof(addr).as(Void*), sizeof(LibC::SockaddrUn).to_u32) == 0
            true
          else
            errno = Errno.value
            return false if errno.econnrefused? || errno.enoent?
            # Anything else (a full backlog, a permission problem) means
            # something is there: do not remove it.
            true
          end
        ensure
          LibC.close(probe)
        end
      end

      private def sockaddr : LibC::SockaddrUn
        addr = LibC::SockaddrUn.new
        addr.sun_len = (3 + @file_name.bytesize + 1).to_u8
        addr.sun_family = LibC::AF_UNIX.to_u8
        @file_name.to_slice.each_with_index { |byte, i| addr.sun_path[i] = byte }
        addr
      end

      private def bind_socket(dirfd : Int32) : UNIXServer
        fd = LibC.socket(LibC::AF_UNIX, LibC::SOCK_SEQPACKET | LibC::SOCK_CLOEXEC, 0)
        raise SafeFS::Error.new("socket", Errno.value) if fd < 0
        addr = sockaddr
        old_mask = LibC.umask(LibC::ModeT.new(~@mode & 0o777))
        begin
          r = LibPrivsep.bindat(dirfd, fd, pointerof(addr).as(Void*), sizeof(LibC::SockaddrUn).to_u32)
          bind_errno = Errno.value
        ensure
          LibC.umask(old_mask)
        end
        if r != 0
          LibC.close(fd)
          raise AlreadyRunningError.new("#{@path} appeared meanwhile") if bind_errno.eaddrinuse?
          raise SafeFS::Error.new("bind #{@path}", bind_errno)
        end

        stat = SafeFS.lstat(dirfd, @file_name)
        unless stat && (stat.st_mode & LibC::S_IFMT) == LibC::S_IFSOCK && trusted_owner?(stat.st_uid) &&
               (stat.st_mode & 0o777) == @mode
          unlink(dirfd, @file_name)
          LibC.close(fd)
          raise InsecureDirectoryError.new("#{@path} was not created as a socket with mode #{@mode.to_s(8)}")
        end
        @socket_id = {stat.st_dev.to_u64, stat.st_ino.to_u64}

        if LibC.listen(fd, 128) != 0
          errno = Errno.value
          unlink(dirfd, @file_name)
          LibC.close(fd)
          raise SafeFS::Error.new("listen #{@path}", errno)
        end
        Socket.set_blocking(fd, false)
        UNIXServer.new(fd: fd, type: Socket::Type::SEQPACKET, path: nil)
      end

      private def unlink(dirfd : Int32, name : String) : Nil
        SafeFS::LibSafeFS.unlinkat(dirfd, name, 0)
      end

      private def remove_socket : Nil
        return unless @dirfd >= 0 && (id = @socket_id)
        stat = SafeFS.lstat(@dirfd, @file_name)
        # Only the inode we created: never a socket (or file) someone put in
        # its place.
        if stat && {stat.st_dev.to_u64, stat.st_ino.to_u64} == id
          unlink(@dirfd, @file_name)
        end
        @socket_id = nil
      end
    {% else %}
      private def remove_socket : Nil
      end
    {% end %}

    private def accept_loop(server : UNIXServer) : Nil
      until @stopped
        begin
          client = server.accept?
        rescue ex : IO::Error
          break if @stopped
          log "accept failed: #{ex.message}"
          sleep 100.milliseconds
          next
        end
        break unless client
        begin
          admit(client)
        rescue ex
          log "dropping a client: #{ex.class}"
          client.close rescue nil
        end
      end
    end

    # Decide about a new connection — peer credentials first, nothing is read
    # from it before that — and hand it to an edge.
    private def admit(client : UNIXSocket) : Nil
      peer = Daemon.peer_credentials(client)
      unless allowed?(peer)
        @refused += 1
        log "refused uid=#{peer.uid} pid=#{peer.pid}: not in allow_uids/allow_gids"
        client.close
        return
      end
      if @edges.size >= @max_clients
        @refused += 1
        log "refused uid=#{peer.uid} pid=#{peer.pid}: #{@max_clients} clients already connected"
        client.close
        return
      end
      edge = Edge.new(client, peer: "uid:#{peer.uid}", local: @name, limits: @limits, any_peer: true)
      handler = @factory.call(edge)
      unless handler.api_id == @api_id
        log "handler serves API #{handler.api_id.to_s(16)}, daemon serves #{@api_id.to_s(16)}: dropping client"
        client.close
        return
      end
      edge.serve(handler)
      edge.on_trap { |event| log "trapped uid=#{peer.uid} pid=#{peer.pid} (#{event.kind.to_s.downcase}): #{event.reason}" }
      edge.on_peer_gone { |_event| }
      edge.on_close { @edges.delete(edge) }
      @edges << edge
      edge.start
    end

    private def log(message : String) : Nil
      @log.try &.puts "privsep daemon[#{@name}]: #{message}"
    end
  end
end
