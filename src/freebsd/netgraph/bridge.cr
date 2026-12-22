module FreeBSD::Netgraph
  # A netgraph Ethernet bridge (`ng_bridge`) with virtual interfaces
  # (`ng_eiface`) and NIC uplinks (`ng_ether`): the netgraph alternative to
  # if_bridge with taps and epairs, as used by jng(8) for vnet jails and
  # by vm-bhyve's netgraph switches. bhyve guests attach to a free link
  # directly (`Bridge#free_link`).
  #
  # ```
  # switch = FreeBSD::Netgraph::Bridge.create "vmswitch" do
  #   uplink "em0"   # bridge the NIC (lower and upper hooks)
  #   eiface "jail0" # a new interface, renamed to jail0
  # end
  # switch.eifaces   # => ["jail0"]
  # switch.free_link # => "link3", for a bhyve guest
  # switch.destroy
  # ```
  class Bridge
    getter node : Node

    def initialize(@node : Node)
    end

    # Creates a persistent bridge named `name` and applies the block.
    def self.create(name : String) : Bridge
      create(name) { }
    end

    def self.create(name : String, &) : Bridge
      Netgraph.fixed(name, LibNetgraph::NG_NODESIZ, "node name") if SUPPORTED
      raise ExistsError.new("name", "netgraph node #{name}: exists") if Netgraph.exists?("#{name}:")
      node = Netgraph.create("bridge", "crtmp", "link0")
      bridge = new(node)
      begin
        node.name = name
        node.msg("setpersistent", reply: false) # survives losing its last hook
        Netgraph.release("crtmp")
        spec = BridgeSpec.new
        with spec yield spec
        spec.apply(bridge)
      rescue ex
        bridge.destroy rescue nil
        raise ex
      end
      bridge
    end

    # The bridge named `name`, or nil.
    def self.find(name : String) : Bridge?
      Netgraph.fixed(name, LibNetgraph::NG_NODESIZ, "node name")
      Netgraph.node?("#{name}:").try { |node| node.type == "bridge" ? new(node) : nil }
    end

    # Creates a bridge, yields it, and always destroys it afterwards.
    def self.with(name : String, & : Bridge -> T) : T forall T
      bridge = create(name)
      begin
        yield bridge
      ensure
        bridge.destroy
      end
    end

    def name : String
      @node.name || @node.path
    end

    # The path bhyve and ngctl use (`"vmswitch:"`).
    def path : String
      "#{name}:"
    end

    # The bridge's hooks (`link0`, `uplink1`, …) and their peers.
    def links : Array(Hook)
      @node.hooks
    end

    # The first link hook not in use (`"link3"`), e.g. for a bhyve guest's
    # `network "netgraph", path: bridge.path, peerhook: bridge.free_link`.
    def free_link : String
      used = links.compact_map(&.name.lchop?("link").try(&.to_i?))
      "link#{(0..).find { |number| !used.includes?(number) }}"
    end

    # Interface names of the bridge's eifaces.
    def eifaces : Array(String)
      links.select { |hook| hook.peer.type == "eiface" }.map do |hook|
        Netgraph.eiface_name(Node.new(hook.peer))
      end
    end

    # NICs uplinked to the bridge (through their ng_ether nodes).
    def uplinks : Array(String)
      links.select { |hook| hook.peer.type == "ether" && hook.peer_hook == "lower" }.compact_map(&.peer.name)
    end

    # Adds a new virtual Ethernet interface (ng_eiface) on a free link and
    # returns its name (`ngeth0`, or `name` after a rename).
    def add_eiface(name : String? = nil) : String
      eiface = @node.mkpeer("eiface", free_link, "ether")
      ifname = Netgraph.eiface_name(eiface)
      if name && name != ifname
        begin
          Netgraph.rename_interface(ifname, name)
        rescue ex
          eiface.shutdown rescue nil
          raise ex
        end
        ifname = name
      end
      ifname
    end

    # Removes an eiface (the interface disappears).
    def remove_eiface(name : String) : Nil
      hook = links.find { |link| link.peer.type == "eiface" && Netgraph.eiface_name(Node.new(link.peer)) == name } ||
             raise NotFoundError.new("eiface", "#{self.name}: no eiface #{name}")
      Node.new(hook.peer).shutdown
    end

    # Bridges a NIC: its ng_ether `lower` hook (the wire) and `upper` hook
    # (the host's own stack) both join the bridge, the NIC goes
    # promiscuous and stops rewriting source addresses (like jng(8)).
    def attach(interface : String) : Nil
      ether = Netgraph.ether(interface)
      lower = free_link
      @node.connect(lower, ether.path, "lower")
      begin
        @node.connect(free_link, ether.path, "upper")
        ether.msg("setpromisc 1", reply: false)
        ether.msg("setautosrc 0", reply: false)
      rescue ex
        @node.rmhook(lower) rescue nil
        raise ex
      end
    end

    # Undoes `attach`.
    def detach(interface : String) : Nil
      ether = Netgraph.ether(interface)
      links.each do |hook|
        @node.rmhook(hook.name) if hook.peer.id == ether.id
      end
      ether.msg("setpromisc 0", reply: false) rescue nil
      ether.msg("setautosrc 1", reply: false) rescue nil
    end

    # Per-link counters in ngctl's text form (`msg bridge: getstats N`).
    def stats(link : String) : String
      number = link.lchop("link").to_i? || raise InvalidError.new("stats", "not a link hook: #{link}")
      @node.msg("getstats #{number}") || ""
    end

    # Forgets learned hosts (`msg bridge: reset`).
    def reset : Nil
      @node.msg("reset", reply: false)
    end

    # Removes the eifaces, detaches the uplinks and shuts the bridge down.
    def destroy : Nil
      return unless @node.exists?
      links.each do |hook|
        case hook.peer.type
        when "eiface" then Node.new(hook.peer).shutdown rescue nil
        when "ether"
          if hook.peer_hook == "lower"
            peer = Node.new(hook.peer)
            peer.msg("setpromisc 0", reply: false) rescue nil
            peer.msg("setautosrc 1", reply: false) rescue nil
          end
        end
      end
      @node.shutdown
    end

    def exists? : Bool
      @node.exists?
    end

    def to_s(io : IO) : Nil
      io << path
    end
  end

  # The settings block of `Bridge.create`.
  class BridgeSpec
    getter eiface_names = [] of String?
    getter uplink_names = [] of String

    # A new virtual interface on the bridge, optionally renamed.
    def eiface(name : String? = nil) : Nil
      @eiface_names << name
    end

    # A NIC bridged in (see `Bridge#attach`).
    def uplink(interface : String) : Nil
      @uplink_names << interface
    end

    # :nodoc:
    def apply(bridge : Bridge) : Nil
      @uplink_names.each { |interface| bridge.attach(interface) }
      @eiface_names.each { |name| bridge.add_eiface(name) }
    end
  end

  # :nodoc:
  def self.rename_interface(ifname : String, name : String) : Nil
    raise ArgumentError.new("renaming #{ifname} to #{name}: add require \"freebsd/netgraph/rename\"")
  end

  def self.eiface_name(node : Node) : String
    unquote(node.msg("getifname") || raise SystemError.new("getifname", "#{node} did not say its interface name"))
  end

  # The ng_ether node of a NIC (loads ng_ether.ko first).
  def self.ether(interface : String) : Node
    {% if flag?(:freebsd) %}
      begin
        Kld.ensure_loaded("ng_ether")
      rescue Kld::Error
      end
    {% end %}
    Netgraph.fixed(interface, LibNetgraph::NG_NODESIZ, "interface name")
    node = node?("#{interface}:") || raise NotFoundError.new("ether", "no ng_ether node for #{interface}")
    raise InvalidError.new("ether", "#{interface}: is a #{node.type} node, not ether") unless node.type == "ether"
    node
  end

  # Creates a standalone eiface (not on a bridge) and returns its name.
  def self.create_eiface(name : String? = nil) : String
    node = create("eiface", "crtmp", "ether")
    ifname = eiface_name(node)
    release("crtmp") # eifaces live on without hooks
    Netgraph.rename_interface(ifname, name) if name && name != ifname
    name || ifname
  end

  # Creates two eifaces whose `ether` hooks are connected to each other:
  # netgraph's equivalent of an epair, a virtual cable between two
  # interfaces (move one end into a vnet jail). Returns their names,
  # renamed to `names` if given. Removing either end with
  # `destroy_eiface` leaves the other one without a peer;
  # `destroy_eiface_pair` removes both.
  def self.eiface_pair(names : {String, String}? = nil) : {String, String}
    first = create("eiface", "crtmp", "ether")
    release("crtmp") # the first end lives on without hooks, its ether hook is free again
    begin
      second = first.mkpeer("eiface", "ether", "ether")
      ends = {eiface_name(first), eiface_name(second)}
      if names
        Netgraph.rename_interface(ends[0], names[0]) if names[0] != ends[0]
        Netgraph.rename_interface(ends[1], names[1]) if names[1] != ends[1]
        ends = names
      end
      ends
    rescue ex
      first.peer("ether").shutdown rescue nil
      first.shutdown rescue nil
      raise ex
    end
  end

  # The eiface at the other end of a pair (see `eiface_pair`), or nil.
  def self.eiface_peer(name : String) : String?
    node = eiface_node(name)
    hook = node.hook?("ether")
    return unless hook && hook.peer.type == "eiface"
    eiface_name(Node.new(hook.peer))
  end

  # Removes both ends of an eiface pair.
  def self.destroy_eiface_pair(name : String) : Nil
    node = eiface_node(name)
    if hook = node.hook?("ether")
      Node.new(hook.peer).shutdown if hook.peer.type == "eiface"
    end
    node.shutdown
  end

  private def self.eiface_node(name : String) : Node
    nodes.find { |candidate| candidate.type == "eiface" && eiface_name(candidate) == name } ||
      raise NotFoundError.new("eiface", "no eiface #{name}")
  end

  # Removes an eiface by interface name (`ngctl shutdown ngeth0:`).
  def self.destroy_eiface(name : String) : Nil
    eiface_node(name).shutdown
  end
end
