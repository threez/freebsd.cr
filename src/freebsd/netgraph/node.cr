module FreeBSD::Netgraph
  # Identity of a node as the kernel reports it (`ngctl list`).
  record NodeInfo, name : String?, type : String, id : UInt32, hook_count : UInt32 do
    # The node's absolute path: `"name:"`, or `"[id]:"` for unnamed nodes.
    def path : String
      name.try { |node_name| "#{node_name}:" } || "[#{id.to_s(16)}]:"
    end
  end

  # One hook of a node and what it connects to (`ngctl show node:`).
  record Hook, name : String, peer_hook : String, peer : NodeInfo

  # A control socket: a netgraph `socket` node through which this process
  # sends messages (`NgMkSockNode`). `Netgraph` keeps one per process; open
  # more when separate threads talk to netgraph at the same time.
  class Socket
    getter control : Int32 = -1
    getter data : Int32 = -1
    # How long a request waits for its reply before raising `SystemError`
    # (ETIMEDOUT); a node that never answers must not hang the process.
    property reply_timeout : Time::Span = 30.seconds
    @lock = Mutex.new

    private F_SETFD         =     2
    private FD_CLOEXEC      =     1
    private POLLIN          =     1
    private NGF_RESP        = 1_u32 # ng_message.h: the message is a response
    private MAX_ASCII_REPLY = 16 * 1024

    def initialize(name : String? = nil)
      {% if flag?(:freebsd) %}
        Netgraph.quiet_libnetgraph
        cs = ds = -1
        name_ptr = name ? name.to_unsafe : Pointer(LibC::Char).null
        raise Error.from_errno("NgMkSockNode") if LibNetgraph.NgMkSockNode(name_ptr, pointerof(cs), pointerof(ds)) < 0
        # libnetgraph does not set close-on-exec: do it so a later exec'd
        # child cannot inherit the (privileged) control socket (NET-1).
        {cs, ds}.each { |fd| LibNetgraph.fcntl(fd, F_SETFD, FD_CLOEXEC) }
        @control = cs
        @data = ds
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def close : Nil
      LibC.close(@control) if @control >= 0
      LibC.close(@data) if @data >= 0
      @control = @data = -1
    end

    # Sends a binary message and returns the reply's data when `reply`.
    def send(path : String, cookie : UInt32, cmd : UInt32, arg : Bytes = Bytes.empty, reply : Bool = false,
             op : String = "msg") : Bytes?
      {% if flag?(:freebsd) %}
        Netgraph.check_path!(path)
        @lock.synchronize do
          argp = arg.empty? ? Pointer(Void).null : arg.to_unsafe.as(Void*)
          token = LibNetgraph.NgSendMsg(@control, path, cookie.to_i32!, cmd.to_i32!, argp, arg.size)
          raise Error.from_errno(op, Errno.value, path) if token < 0
          return nil unless reply
          # libnetgraph writes the sender path here (NG_PATHSIZ bytes).
          from = Bytes.new(LibNetgraph::NG_PATHSIZ)
          receive_reply(op, path, token.to_u32!) do |response, length|
            header = response.as(LibNetgraph::NgMsghdr*).value
            head = sizeof(LibNetgraph::NgMsghdr)
            # The data must lie inside the message the kernel delivered.
            raise SystemError.new(op, "#{op}: #{path}: reply is truncated") if header.arglen > length - head
            Bytes.new(response.as(UInt8*) + head, header.arglen).dup
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Waits (bounded by `reply_timeout` overall) for the message that
    # answers the request with `token`, discarding anything else that
    # arrives on the socket, and yields it with its total length. Called
    # with the lock held.
    private def receive_reply(op : String, path : String, token : UInt32, ascii : Bool = false, & : Void*, Int32 -> T) : T forall T
      deadline = Netgraph.monotonic + @reply_timeout
      loop do
        remaining = (deadline - Netgraph.monotonic).total_milliseconds.ceil.to_i
        if remaining <= 0
          raise SystemError.new(op, "#{op}: #{path}: no reply within #{@reply_timeout}", Errno::ETIMEDOUT)
        end
        poll = FiberPoll::LibPoll::PollFd.new(fd: @control, events: POLLIN.to_i16, revents: 0_i16)
        ready = FiberPoll::LibPoll.poll(pointerof(poll), 1_u32, Math.min(remaining, Int32::MAX))
        if ready < 0
          next if Errno.value.eintr?
          raise Error.from_errno(op, Errno.value, path)
        end
        next if ready == 0
        response = Pointer(Void).null
        from = Bytes.new(LibNetgraph::NG_PATHSIZ)
        length = if ascii
                   LibNetgraph.NgAllocRecvAsciiMsg(@control, pointerof(response), from.to_unsafe.as(LibC::Char*))
                 else
                   LibNetgraph.NgAllocRecvMsg(@control, pointerof(response), from.to_unsafe.as(LibC::Char*))
                 end
        raise Error.from_errno(op, Errno.value, path) if length < 0
        begin
          # NgAllocRecvAsciiMsg returns the length of the text, not of the
          # message: only a binary reply can be checked against the header size.
          next if !ascii && length < sizeof(LibNetgraph::NgMsghdr)
          header = response.as(LibNetgraph::NgMsghdr*).value
          if ascii
            # libnetgraph converts the text with messages of its own, so the
            # token NgSendAsciiMsg returns is not the reply's: take the next
            # response (stray requests and notifications are skipped).
            next unless header.flags & NGF_RESP != 0
          else
            next if header.token != token
          end
          return yield response, length
        ensure
          LibC.free(response)
        end
      end
    end

    # Names the node at `path` (libnetgraph's `NgNameNode`).
    def name_node(path : String, name : String) : Nil
      {% if flag?(:freebsd) %}
        Netgraph.check_path!(path)
        Netgraph.fixed(name, LibNetgraph::NG_NODESIZ, "node name")
        @lock.synchronize do
          raise Error.from_errno("name", Errno.value, "#{path} #{name}") if LibNetgraph.NgNameNode(@control, path, "%s", name) < 0
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Sends a message in ngctl's text form (`"getstats 0"`,
    # `"setpersistent"`) and returns the reply in text form, if the node
    # answers. The kernel parses and formats both (ng_parse).
    def ascii(path : String, message : String, reply : Bool = true) : String?
      {% if flag?(:freebsd) %}
        Netgraph.check_path!(path)
        op = "msg #{path} #{message.split(' ', 2).first}"
        @lock.synchronize do
          token = LibNetgraph.NgSendAsciiMsg(@control, path, "%s", message)
          raise Error.from_errno(op, Errno.value) if token < 0
          return nil unless reply
          receive_reply(op, path, token.to_u32!, ascii: true) do |response, length|
            # The header is the binary reply's: its arglen is not the length
            # of the text, which libnetgraph NUL-terminates.
            header = response.as(LibNetgraph::NgMsghdr*).value
            next nil if header.arglen == 0
            head = sizeof(LibNetgraph::NgMsghdr)
            # The returned length is not the message's: the text is NUL
            # terminated by libnetgraph (a node's text reply is at most
            # NG_TEXTRESPONSE = 1024 bytes); the cap is only a safety net.
            text = response.as(UInt8*) + head
            String.new(text, Netgraph.strnlen(text, MAX_ASCII_REPLY))
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end
  end

  # :nodoc:
  def self.monotonic : Time::Span
    seconds, nanoseconds = Crystal::System::Time.monotonic
    Time::Span.new(seconds: seconds, nanoseconds: nanoseconds)
  end

  @@socket : Socket? = nil
  @@socket_lock = Mutex.new
  @@quiet = false

  # The process-wide control socket (created on first use; loads
  # ng_socket.ko when needed).
  def self.socket : Socket
    @@socket_lock.synchronize { @@socket ||= Socket.new }
  end

  # Closes the process-wide control socket.
  def self.close : Nil
    @@socket_lock.synchronize do
      @@socket.try(&.close)
      @@socket = nil
    end
  end

  # :nodoc:
  # libnetgraph warns on stderr for every failed call; errors are raised
  # instead.
  def self.quiet_libnetgraph : Nil
    {% if flag?(:freebsd) %}
      return if @@quiet
      @@quiet = true
      silent = ->(_format : LibC::Char*) { }
      LibNetgraph.NgSetErrLog(silent.pointer, silent.pointer)
    {% end %}
  end

  # :nodoc:
  def self.check_path!(path : String) : Nil
    if path.empty? || path.bytesize >= LibNetgraph::NG_PATHSIZ || path.includes?('\0')
      raise InvalidError.new("path", "invalid netgraph path #{path.inspect}")
    end
  end

  # :nodoc:
  def self.fixed(value : String, size : Int, what : String) : Bytes
    if value.empty? || value.bytesize >= size || value.includes?('\0') || value =~ /[\s.:\[\]]/ && what != "path"
      raise InvalidError.new(what, "invalid #{what} #{value.inspect}")
    end
    bytes = Bytes.new(size)
    bytes.copy_from(value.to_unsafe, value.bytesize)
    bytes
  end

  # :nodoc:
  def self.strnlen(pointer : UInt8*, size : Int) : Int32
    length = 0
    while length < size && pointer[length] != 0
      length += 1
    end
    length
  end

  # :nodoc:
  def self.read_fixed(bytes : Bytes | UInt8*, size : Int = 32) : String
    pointer = bytes.is_a?(Bytes) ? bytes.to_unsafe : bytes
    String.new(pointer, Netgraph.strnlen(pointer, size))
  end

  # :nodoc:
  def self.node_info(raw : LibNetgraph::Nodeinfo) : NodeInfo
    name = read_fixed(raw.name.to_unsafe)
    NodeInfo.new(name.empty? ? nil : name, read_fixed(raw.type.to_unsafe), raw.id, raw.hooks)
  end

  # Every node (`ngctl list`).
  def self.nodes : Array(Node)
    data = socket.send(".", LibNetgraph::NGM_GENERIC_COOKIE, LibNetgraph::NGM_LISTNODES, reply: true, op: "list") ||
           Bytes.empty
    return [] of Node if data.size < 4
    count = IO::ByteFormat::SystemEndian.decode(UInt32, data[0, 4])
    size = sizeof(LibNetgraph::Nodeinfo)
    # Never trust the count beyond the bytes actually delivered.
    if 4_u64 + count.to_u64 * size > data.size
      raise SystemError.new("list", "list: reply holds fewer nodes than it claims")
    end
    Array(Node).new(count) do |index|
      raw = (data.to_unsafe + 4 + index * size).as(LibNetgraph::Nodeinfo*).value
      Node.new(node_info(raw))
    end
  end

  # The node at `path` (`"name:"`, `"[id]:"`, `"name:hook"` for the node
  # behind a hook), or nil.
  def self.node?(path : String) : Node?
    path = "#{path}:" unless path.includes?(':') || path == "."
    data = socket.send(path, LibNetgraph::NGM_GENERIC_COOKIE, LibNetgraph::NGM_NODEINFO, reply: true, op: "info")
    return unless data && data.size >= sizeof(LibNetgraph::Nodeinfo)
    Node.new(node_info(data.to_unsafe.as(LibNetgraph::Nodeinfo*).value))
  rescue ex : Error
    errno = ex.errno
    # A node being shut down (shutdown is queued) still has its id, but
    # messages to it fail with EINVAL.
    gone = errno.try { |code| code.enoent? || code.esrch? || code.eaddrnotavail? } ||
           (errno.try(&.einval?) && path.matches?(/\A\[[0-9a-fA-F]+\]:\z/))
    raise ex unless gone
    nil
  end

  def self.node(path : String) : Node
    node?(path) || raise NotFoundError.new("info", "no netgraph node #{path}")
  end

  def self.exists?(path : String) : Bool
    !node?(path).nil?
  end

  # Strips the quotes of a string in ngctl's text form (`"\"ngeth0\""`).
  def self.unquote(text : String) : String
    text = text.strip
    return text unless text.size >= 2 && text.starts_with?('"') && text.ends_with?('"')
    text[1...-1].gsub(/\\(.)/) { $1 }
  end

  # A netgraph node. Messages go to it by its id, so renames do not
  # matter.
  class Node
    getter info : NodeInfo

    def initialize(@info : NodeInfo)
    end

    def name : String?
      @info.name
    end

    def type : String
      @info.type
    end

    def id : UInt32
      @info.id
    end

    # The id-based path (`"[1a]:"`), stable across renames.
    def path : String
      "[#{id.to_s(16)}]:"
    end

    # Reads the node again.
    def reload : self
      @info = Netgraph.node(path).info
      self
    end

    def exists? : Bool
      Netgraph.exists?(path)
    end

    # The node's hooks and their peers (`ngctl show`).
    def hooks : Array(Hook)
      data = Netgraph.socket.send(path, LibNetgraph::NGM_GENERIC_COOKIE, LibNetgraph::NGM_LISTHOOKS, reply: true,
        op: "show") || Bytes.empty
      head = sizeof(LibNetgraph::Nodeinfo)
      return [] of Hook if data.size < head
      info = data.to_unsafe.as(LibNetgraph::Nodeinfo*).value
      size = sizeof(LibNetgraph::Linkinfo)
      if head.to_u64 + info.hooks.to_u64 * size > data.size
        raise SystemError.new("show", "show: reply holds fewer hooks than it claims")
      end
      Array(Hook).new(info.hooks) do |index|
        link = (data.to_unsafe + head + index * size).as(LibNetgraph::Linkinfo*).value
        Hook.new(Netgraph.read_fixed(link.ourhook.to_unsafe), Netgraph.read_fixed(link.peerhook.to_unsafe),
          Netgraph.node_info(link.nodeinfo))
      end
    end

    # The hook named `name`, or nil.
    def hook?(name : String) : Hook?
      hooks.find { |hook| hook.name == name }
    end

    # The node at the other end of a hook.
    def peer(hook : String) : Node
      found = hook?(hook) || raise NotFoundError.new("show", "#{self} has no hook #{hook}")
      Node.new(found.peer)
    end

    # Names the node (`ngctl name`).
    def name=(value : String) : String
      Netgraph.socket.name_node(path, value)
      reload
      value
    end

    # Creates a new node of `type` connected to this one: our `hook` to
    # its `peer_hook` (`ngctl mkpeer`). Returns the new node.
    def mkpeer(type : String, hook : String, peer_hook : String) : Node
      arg = Bytes.new(sizeof(LibNetgraph::NgmMkpeer))
      arg[0, 32].copy_from(Netgraph.fixed(type, LibNetgraph::NG_TYPESIZ, "node type"))
      arg[32, 32].copy_from(Netgraph.fixed(hook, LibNetgraph::NG_HOOKSIZ, "hook name"))
      arg[64, 32].copy_from(Netgraph.fixed(peer_hook, LibNetgraph::NG_HOOKSIZ, "hook name"))
      Netgraph.socket.send(path, LibNetgraph::NGM_GENERIC_COOKIE, LibNetgraph::NGM_MKPEER, arg, op: "mkpeer")
      peer(hook)
    end

    # Connects our `hook` to `peer_hook` of the node at `peer_path`
    # (`ngctl connect`).
    def connect(hook : String, peer_path : String | Node, peer_hook : String) : self
      target = peer_path.is_a?(Node) ? peer_path.path : peer_path
      Netgraph.check_path!(target)
      arg = Bytes.new(sizeof(LibNetgraph::NgmConnect))
      arg.copy_from(target.to_unsafe, target.bytesize)
      arg[512, 32].copy_from(Netgraph.fixed(hook, LibNetgraph::NG_HOOKSIZ, "hook name"))
      arg[544, 32].copy_from(Netgraph.fixed(peer_hook, LibNetgraph::NG_HOOKSIZ, "hook name"))
      Netgraph.socket.send(path, LibNetgraph::NGM_GENERIC_COOKIE, LibNetgraph::NGM_CONNECT, arg, op: "connect")
      self
    end

    # Disconnects a hook (`ngctl rmhook`).
    def rmhook(hook : String) : self
      arg = Netgraph.fixed(hook, LibNetgraph::NG_HOOKSIZ, "hook name")
      Netgraph.socket.send(path, LibNetgraph::NGM_GENERIC_COOKIE, LibNetgraph::NGM_RMHOOK, arg, op: "rmhook")
      self
    end

    # Removes the node (`ngctl shutdown`).
    def shutdown : Nil
      Netgraph.socket.send(path, LibNetgraph::NGM_GENERIC_COOKIE, LibNetgraph::NGM_SHUTDOWN, op: "shutdown")
    end

    # Sends a node-specific message in ngctl's text form and returns the
    # text reply (`ngctl msg node: getstats 0`).
    def msg(message : String, reply : Bool = true) : String?
      Netgraph.socket.ascii(path, message, reply)
    end

    def to_s(io : IO) : Nil
      io << (name.try { |node_name| "#{node_name}:" } || path)
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Netgraph::Node " << self << " type=" << type << " id=" << id.to_s(16) << '>'
    end

    def ==(other : Node) : Bool
      id == other.id
    end
  end

  # Creates a node of `type` hooked to this process's control socket (our
  # `hook` to its `peer_hook`) and returns it. Name and connect it, then
  # `Netgraph.release(hook)`. Most node types shut down when their last
  # hook goes; a bridge can be made persistent before.
  def self.create(type : String, hook : String = "tmp", peer_hook : String = "link0") : Node
    Node.new(node(".").info).mkpeer(type, hook, peer_hook)
  end

  # Disconnects a hook of this process's control socket.
  def self.release(hook : String = "tmp") : Nil
    Node.new(node(".").info).rmhook(hook)
  end
end
