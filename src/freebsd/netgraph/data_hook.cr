require "socket"

module FreeBSD::Netgraph
  # A data hook: packets in and out of netgraph through a socket node of
  # this process (ng_socket's data side, `NgSendData` / `NgRecvData`).
  # Each `DataHook` owns its own socket node, whose `hook` connects to a
  # hook of another node; closing it removes the socket node.
  #
  # ```
  # # send a frame out of an ng_ether's lower hook … and read replies
  # FreeBSD::Netgraph::DataHook.connect("em0:", "orphans") do |hook|
  #   hook.send(frame)
  #   hook.receive(1.second) # => Bytes or nil
  # end
  # ```
  #
  # Receiving waits without blocking other fibers.
  class DataHook
    # The socket node's own control socket (to configure nodes it creates).
    getter socket : Socket
    # The socket node's hook name.
    getter hook : String
    getter? closed : Bool = false
    private F_DUPFD_CLOEXEC = 17 # the copy is close-on-exec (NET-1)
    @io : IO::FileDescriptor

    # :nodoc:
    def initialize(@socket : Socket, @hook : String)
      @io = DataHook.reader(@socket.data)
    end

    # :nodoc:
    def self.reader(fd : Int32) : IO::FileDescriptor
      {% if flag?(:freebsd) %}
        copy = LibNetgraph.fcntl(fd, F_DUPFD_CLOEXEC, 0)
        raise Error.from_errno("fcntl(F_DUPFD_CLOEXEC)", Errno.value) if copy < 0
        ::Socket.set_blocking(copy, false)
        IO::FileDescriptor.new(copy)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # A new socket node with `hook` connected to `peer_hook` of the node at
    # `path` (`ngctl connect`).
    def self.connect(path : String | Node, peer_hook : String, hook : String = "data") : DataHook
      socket = Socket.new
      begin
        target = path.is_a?(Node) ? path.path : path
        Netgraph.check_path!(target)
        arg = Bytes.new(sizeof(LibNetgraph::NgmConnect))
        arg.copy_from(target.to_unsafe, target.bytesize)
        arg[512, 32].copy_from(Netgraph.fixed(hook, LibNetgraph::NG_HOOKSIZ, "hook name"))
        arg[544, 32].copy_from(Netgraph.fixed(peer_hook, LibNetgraph::NG_HOOKSIZ, "hook name"))
        socket.send(".", LibNetgraph::NGM_GENERIC_COOKIE, LibNetgraph::NGM_CONNECT, arg, op: "connect")
        new(socket, hook)
      rescue ex
        socket.close
        raise ex
      end
    end

    # Yields a connected data hook and closes it afterwards.
    def self.connect(path : String | Node, peer_hook : String, hook : String = "data", & : DataHook -> T) : T forall T
      data = connect(path, peer_hook, hook)
      begin
        yield data
      ensure
        data.close
      end
    end

    # A new socket node with a new node of `type` attached to its `hook`
    # (at the new node's `peer_hook`, `ngctl mkpeer`). The new node lives
    # as long as the hook, unless it is made persistent or connected
    # elsewhere. Returns the hook and the new node.
    def self.mkpeer(type : String, peer_hook : String, hook : String = "data") : {DataHook, Node}
      socket = Socket.new
      begin
        arg = Bytes.new(sizeof(LibNetgraph::NgmMkpeer))
        arg[0, 32].copy_from(Netgraph.fixed(type, LibNetgraph::NG_TYPESIZ, "node type"))
        arg[32, 32].copy_from(Netgraph.fixed(hook, LibNetgraph::NG_HOOKSIZ, "hook name"))
        arg[64, 32].copy_from(Netgraph.fixed(peer_hook, LibNetgraph::NG_HOOKSIZ, "hook name"))
        socket.send(".", LibNetgraph::NGM_GENERIC_COOKIE, LibNetgraph::NGM_MKPEER, arg, op: "mkpeer")
        data = new(socket, hook)
        {data, data.peer}
      rescue ex
        socket.close
        raise ex
      end
    end

    # The socket node itself.
    def node : Node
      info = @socket.send(".", LibNetgraph::NGM_GENERIC_COOKIE, LibNetgraph::NGM_NODEINFO, reply: true, op: "info") ||
             raise SystemError.new("info", "no reply from the socket node")
      Node.new(Netgraph.node_info(info.to_unsafe.as(LibNetgraph::Nodeinfo*).value))
    end

    # The node at the other end of the hook.
    def peer : Node
      node.peer(@hook)
    end

    # Sends one packet out of the hook.
    def send(data : Bytes) : Nil
      raise Error.new("send", "data hook is closed", Errno::EBADF) if @closed
      {% if flag?(:freebsd) %}
        if LibNetgraph.NgSendData(@socket.data, @hook, data.to_unsafe, data.size) < 0
          raise Error.from_errno("send", Errno.value, @hook)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # :ditto:
    def send(data : String) : Nil
      send(data.to_slice)
    end

    # The next packet that arrives on the hook, waiting up to `timeout`
    # (forever when nil); nil on timeout or when the hook is closed.
    def receive(timeout : Time::Span? = nil, max_size : Int32 = 65536) : Bytes?
      return if @closed
      buffer = Bytes.new(max_size)
      @io.read_timeout = timeout
      size = @io.read(buffer)
      buffer[0, size]
    rescue IO::TimeoutError
      nil
    rescue ex : IO::Error
      return if @closed
      raise Error.from_errno("receive", ex.os_error.as?(Errno) || Errno::EIO, @hook)
    end

    # Removes the socket node (and with it the hook). Idempotent.
    def close : Nil
      return if @closed
      @closed = true
      @io.close
      @socket.close
    end

    def to_s(io : IO) : Nil
      io << "#<FreeBSD::Netgraph::DataHook " << @hook << '>'
    end

    def inspect(io : IO) : Nil
      to_s(io)
    end
  end
end
