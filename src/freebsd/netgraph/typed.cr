module FreeBSD::Netgraph
  # Common ground of the typed node wrappers (`Vlan`, `Nat`, `KSocket`):
  # the node, its path and text messages.
  abstract class TypedNode
    getter node : Node

    def initialize(@node : Node)
    end

    # The node's path (`"name:"` or `"[id]:"`).
    def path : String
      @node.path
    end

    def name : String?
      @node.name
    end

    # Sends a message in text form (see `Node#msg`).
    def msg(message : String, reply : Bool = true) : String?
      @node.msg(message, reply)
    end

    def exists? : Bool
      @node.exists?
    end

    # Removes the node (`ngctl shutdown`).
    def destroy : Nil
      @node.shutdown if @node.exists?
    end

    def to_s(io : IO) : Nil
      io << path
    end

    # :nodoc:
    def self.attach_node(type : String, peer : String | Node, peer_hook : String, hook : String, name : String?) : Node
      peer_node = peer.is_a?(Node) ? peer : Netgraph.node(peer)
      node = peer_node.mkpeer(type, peer_hook, hook)
      node.name = name if name
      node
    end

    # :nodoc:
    def self.check_type!(node : Node, type : String) : Nil
      raise InvalidError.new(type, "#{node} is a #{node.type} node, not #{type}") unless node.type == type
    end
  end

  # An 802.1Q VLAN switch (`ng_vlan`): frames on `downstream` carry tags,
  # each filter maps a VLAN id to a hook that sends and receives them
  # untagged.
  #
  # ```
  # vlan = FreeBSD::Netgraph::Vlan.on_interface("em0", name: "em0vlan")
  # vlan.add_eiface(10, "vlan10") # a new interface for VLAN 10
  # vlan.filters                  # => {"vlan10" => 10}
  # vlan.destroy                  # removes its eifaces too
  # ```
  class Vlan < TypedNode
    # A new vlan node whose `hook` (normally `downstream`) connects to
    # `peer_hook` of the node at `peer`.
    def self.attach(peer : String | Node, peer_hook : String, hook : String = "downstream", name : String? = nil) : Vlan
      new(TypedNode.attach_node("vlan", peer, peer_hook, hook, name))
    end

    # A new vlan node on a NIC's ng_ether `lower` hook.
    def self.on_interface(interface : String, name : String? = nil) : Vlan
      attach(Netgraph.ether(interface), "lower", "downstream", name)
    end

    # The vlan node at `path`.
    def self.open(path : String) : Vlan
      node = Netgraph.node(path)
      TypedNode.check_type!(node, "vlan")
      new(node)
    end

    # Sends VLAN `vid` (1..4094) to and from `hook`, which must exist
    # (`addfilter`).
    def add_filter(vid : Int, hook : String) : Nil
      raise InvalidError.new("addfilter", "VLAN id must be 1..4094, not #{vid}") unless 1 <= vid <= 4094
      msg(%(addfilter { hook=#{Netgraph.quote(hook)} vid=#{vid} }), reply: false)
    end

    # Removes the filter of `hook` (`delfilter`).
    def remove_filter(hook : String) : Nil
      msg("delfilter #{Netgraph.quote(hook)}", reply: false)
    end

    # Removes the filter of VLAN `vid` (`delvidflt`).
    def remove_vid(vid : Int) : Nil
      msg("delvidflt #{vid}", reply: false)
    end

    # The filters: hook => VLAN id (`gettable`).
    def filters : Hash(String, UInt16)
      table = Netgraph.parse(msg("gettable") || "{}")
      result = {} of String => UInt16
      entries = table.as?(Hash(String, Value)).try(&.["filter"]?).as?(Array(Value)) || [] of Value
      entries.each do |entry|
        fields = entry.as?(Hash(String, Value)) || next
        hook = fields["hook"]?.as?(String) || next
        vid = (fields["vid"]? || fields["vlan"]?).as?(String).try(&.to_u16?) || next
        result[hook] = vid
      end
      result
    end

    # Creates an ng_eiface on a new hook `vlan<vid>` that carries VLAN
    # `vid`, renamed to `name` if given. Returns the interface name.
    def add_eiface(vid : Int, name : String? = nil) : String
      hook = "vlan#{vid}"
      eiface = @node.mkpeer("eiface", hook, "ether")
      begin
        add_filter(vid, hook)
        ifname = Netgraph.eiface_name(eiface)
        FreeBSD::Net.interface(ifname).rename(name) if name && name != ifname
        name || ifname
      rescue ex
        eiface.shutdown rescue nil
        raise ex
      end
    end

    # Removes the eifaces on the VLAN hooks, then the node.
    def destroy : Nil
      return unless exists?
      @node.hooks.each do |hook|
        Node.new(hook.peer).shutdown rescue nil if hook.peer.type == "eiface"
      end
      @node.shutdown if exists?
    end
  end

  # Network address translation with libalias (`ng_nat`): outgoing packets
  # arriving on `out` get the alias address and leave on `in`; replies
  # arriving on `in` are translated back and leave on `out`. Used with
  # ipfw's `netgraph` action (`mkpeer ipfw: nat 60 out`,
  # `connect ipfw: nat: 61 in`) or between other nodes.
  #
  # ```
  # nat = FreeBSD::Netgraph::Nat.attach("ipfw:", "60", hook: "out", name: "natA")
  # nat.alias_address = "192.0.2.1"
  # nat.mode = FreeBSD::Netgraph::Nat::Mode::SamePorts
  # nat.redirect_port(:tcp, "10.0.0.5", 80, alias_port: 8080)
  # ```
  class Nat < TypedNode
    # libalias mode flags (`setmode`, `NG_NAT_*`).
    @[Flags]
    enum Mode : UInt32
      Log                    =  0x01
      DenyIncoming           =  0x02
      SamePorts              =  0x04
      UnregisteredOnly       =  0x10
      ResetOnAddressChange   =  0x20
      ProxyOnly              =  0x40
      Reverse                =  0x80
      UnregisteredCgn        = 0x100
      UdpEndpointIndependent = 0x200
    end

    # `Redirect#proto` of an address redirect (`NG_NAT_REDIRPROTO_ADDR`,
    # IPPROTO_MAX + 3).
    PROTO_ADDRESS = 259_u16

    # A static translation (`listredirects`). `proto` is the IP protocol of
    # a port redirect, `PROTO_ADDRESS` for an address redirect.
    record Redirect, id : UInt32, local_address : String, alias_address : String, remote_address : String,
      local_port : UInt16, alias_port : UInt16, remote_port : UInt16, proto : UInt16, description : String do
      # True for a whole-address redirect (`redirect_address`).
      def address? : Bool
        proto == PROTO_ADDRESS
      end
    end

    # A new nat node whose `hook` (`in` or `out`) connects to `peer_hook`
    # of the node at `peer`.
    def self.attach(peer : String | Node, peer_hook : String, hook : String = "in", name : String? = nil) : Nat
      new(TypedNode.attach_node("nat", peer, peer_hook, hook, name))
    end

    # The nat node at `path`.
    def self.open(path : String) : Nat
      node = Netgraph.node(path)
      TypedNode.check_type!(node, "nat")
      new(node)
    end

    # The address outgoing packets get (`setaliasaddr`).
    def alias_address=(address : String) : String
      msg("setaliasaddr #{Nat.ip(address)}", reply: false)
      address
    end

    # Where unknown incoming packets go (`settarget`).
    def target_address=(address : String) : String
      msg("settarget #{Nat.ip(address)}", reply: false)
      address
    end

    # Sets the libalias mode flags; flags not given are cleared.
    def mode=(mode : Mode) : Mode
      msg("setmode { flags=#{mode.value} mask=#{UInt32::MAX} }", reply: false)
      mode
    end

    # Forwards `alias_port` (of the alias address, or `alias_address`) to
    # `local_address:local_port` (`redirectport`). Returns the redirect id.
    def redirect_port(proto : Symbol | Int, local_address : String, local_port : Int, *, alias_port : Int,
                      alias_address : String? = nil, remote_address : String? = nil, remote_port : Int = 0,
                      description : String? = nil) : UInt32
      number = case proto
               when :tcp then 6
               when :udp then 17
               when Int  then proto
               else           raise InvalidError.new("redirectport", "proto must be :tcp, :udp or a number")
               end
      fields = ["local_addr=#{Nat.ip(local_address)}", "local_port=#{local_port}", "alias_port=#{alias_port}",
                "proto=#{number}"]
      fields << "alias_addr=#{Nat.ip(alias_address)}" if alias_address
      fields << "remote_addr=#{Nat.ip(remote_address)}" if remote_address
      fields << "remote_port=#{remote_port}" unless remote_port.zero?
      fields << "description=#{Netgraph.quote(description)}" if description
      redirect_id("redirectport { #{fields.join(' ')} }")
    end

    # Maps the whole `alias_address` to `local_address` (`redirectaddr`).
    # Returns the redirect id.
    def redirect_address(local_address : String, alias_address : String, description : String? = nil) : UInt32
      fields = ["local_addr=#{Nat.ip(local_address)}", "alias_addr=#{Nat.ip(alias_address)}"]
      fields << "description=#{Netgraph.quote(description)}" if description
      redirect_id("redirectaddr { #{fields.join(' ')} }")
    end

    # Removes a redirect (`redirectdelete`).
    def delete_redirect(id : Int) : Nil
      msg("redirectdelete #{id}", reply: false)
    end

    # The static redirects (`listredirects`).
    def redirects : Array(Redirect)
      list = Netgraph.parse(msg("listredirects") || "{}").as?(Hash(String, Value))
      entries = list.try(&.["redirects"]?).as?(Array(Value)) || [] of Value
      entries.compact_map do |entry|
        fields = entry.as?(Hash(String, Value)) || next
        text = ->(key : String) { fields[key]?.as?(String) || "" }
        number = ->(key : String) { text.call(key).to_u32? || 0_u32 }
        short = ->(key : String) { text.call(key).to_u16? || 0_u16 }
        Redirect.new(number.call("id"), text.call("local_addr").presence || "0.0.0.0",
          text.call("alias_addr").presence || "0.0.0.0", text.call("remote_addr").presence || "0.0.0.0",
          short.call("local_port"), short.call("alias_port"), short.call("remote_port"),
          short.call("proto"), text.call("description"))
      end
    end

    # libalias's link counters (`libaliasinfo`): `tcpLinkCount`, ….
    def info : Hash(String, UInt32)
      fields = Netgraph.parse(msg("libaliasinfo") || "{}").as?(Hash(String, Value)) || {} of String => Value
      fields.compact_map { |key, value| value.as?(String).try(&.to_u32?).try { |number| {key, number} } }.to_h
    end

    private def redirect_id(message : String) : UInt32
      reply = msg(message) || raise SystemError.new("redirect", "#{self} did not return a redirect id")
      Netgraph.parse(reply).as?(String).try(&.to_u32?) ||
        raise SystemError.new("redirect", "#{self} returned #{reply.inspect}, not a redirect id")
    end

    # :nodoc:
    def self.ip(address : String) : String
      ::Socket::IPAddress.valid_v4?(address) || raise InvalidError.new("nat", "not an IPv4 address: #{address.inspect}")
      address
    end
  end

  # A kernel socket as a netgraph node (`ng_ksocket`): what arrives on its
  # hook is sent through the socket, what the socket receives leaves the
  # hook. With a `DataHook` this process can use it like a socket.
  #
  # ```
  # hook, sock = FreeBSD::Netgraph::KSocket.open(:inet, :dgram, :udp)
  # sock.bind("127.0.0.1", 0)
  # sock.connect("127.0.0.1", 5353)
  # hook.send("query")
  # hook.receive(1.second)
  # hook.close # the ksocket goes with its hook
  # ```
  class KSocket < TypedNode
    # A new ksocket on a `DataHook` of this process; the node's hook name
    # (`inet/dgram/udp`) chooses the socket.
    def self.open(family : Symbol = :inet, type : Symbol = :dgram, proto : Symbol = :udp) : {DataHook, KSocket}
      data, node = DataHook.mkpeer("ksocket", KSocket.hook_name(family, type, proto))
      {data, new(node)}
    end

    # A new ksocket whose socket hook connects to `peer_hook` of `peer`.
    def self.attach(peer : String | Node, peer_hook : String, family : Symbol = :inet, type : Symbol = :dgram,
                    proto : Symbol = :udp, name : String? = nil) : KSocket
      new(TypedNode.attach_node("ksocket", peer, peer_hook, hook_name(family, type, proto), name))
    end

    # :nodoc:
    def self.hook_name(family : Symbol, type : Symbol, proto : Symbol) : String
      raise InvalidError.new("ksocket", "family must be :inet, :inet6 or :local") unless family.in?(:inet, :inet6, :local)
      raise InvalidError.new("ksocket", "type must be :stream, :dgram, :raw or :seqpacket") unless type.in?(:stream, :dgram, :raw, :seqpacket)
      "#{family}/#{type}/#{proto}"
    end

    # Binds the socket (`bind inet/127.0.0.1:5353`).
    def bind(address : String, port : Int) : Nil
      msg("bind #{KSocket.sockaddr(address, port)}", reply: false)
    end

    # Connects the socket (`connect inet/192.0.2.1:53`).
    def connect(address : String, port : Int) : Nil
      msg("connect #{KSocket.sockaddr(address, port)}", reply: false)
    end

    # Listens on a stream socket (`listen`).
    def listen(backlog : Int = 128) : Nil
      msg("listen #{backlog}", reply: false)
    end

    # The local address and port (`getname`), nil if unbound.
    def local_address : {String, UInt16}?
      KSocket.parse_sockaddr(msg("getname"))
    end

    # The peer's address and port (`getpeername`), nil if not connected.
    def remote_address : {String, UInt16}?
      KSocket.parse_sockaddr(msg("getpeername"))
    rescue Error
      nil
    end

    # :nodoc:
    def self.sockaddr(address : String, port : Int) : String
      ip = ::Socket::IPAddress.new(address, port.to_i32)
      ip.family.inet6? ? "inet6/[#{ip.address}]:#{port}" : "inet/#{ip.address}:#{port}"
    rescue ex : ::Socket::Error
      raise InvalidError.new("ksocket", ex.message || "bad address #{address.inspect}")
    end

    # :nodoc:
    # `inet/127.0.0.1:5353` or `inet6/[::1]:5353`.
    def self.parse_sockaddr(text : String?) : {String, UInt16}?
      value = Netgraph.unquote(text || return)
      if match = value.match(/\Ainet\/([\d.]+):(\d+)\z/) || value.match(/\Ainet6\/\[([0-9a-fA-F:.]+)\]:(\d+)\z/)
        {match[1], match[2].to_u16}
      end
    end
  end
end
