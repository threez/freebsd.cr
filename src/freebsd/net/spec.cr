module FreeBSD::Net
  # The settings of an interface, like the arguments of `ifconfig`. The
  # block of `Net.create` and `Interface#update` is evaluated against it;
  # each directive records one setting, applied in a fixed order (name,
  # MTU, MAC, description, members, addresses, then up/down).
  class Spec
    getter new_name : String? = nil
    getter mtu_value : UInt32? = nil
    getter mac_value : MACAddress? = nil
    getter description_value : String? = nil
    getter? description_set = false
    getter state : Bool? = nil
    @down_first = false
    getter add_addresses = [] of IPAddress
    getter remove_addresses = [] of IPAddress
    getter add_members = [] of String
    getter remove_members = [] of String

    # Renames the interface (`ifconfig … name vmswitch`).
    def name(value : String) : Nil
      Net.copy_name(Bytes.new(LibNet::IFNAMSIZ).to_unsafe, value)
      @new_name = value
    end

    def mtu(value : Int) : Nil
      raise InvalidError.new("mtu", "invalid MTU #{value}") unless 0 < value <= 65535
      @mtu_value = value.to_u32
    end

    # The MAC address (`ether`).
    def mac(value : String) : Nil
      @mac_value = MACAddress.parse(value)
    end

    def ether(value : String) : Nil
      mac(value)
    end

    def description(value : String?) : Nil
      @description_value = value
      @description_set = true
    end

    def up(value : Bool = true) : Nil
      @down_first = true unless value
      @state = value
    end

    def down : Nil
      @down_first = true
      @state = false
    end

    # Adds addresses (`inet 192.0.2.1/24`, `inet6 2001:db8::1/64`).
    def address(*values : String) : Nil
      values.each { |value| @add_addresses << IPAddress.parse(value) }
    end

    def remove_address(*values : String) : Nil
      values.each { |value| @remove_addresses << IPAddress.parse(value) }
    end

    def remove_member(*names : String | Interface) : Nil
      names.each { |member| @remove_members << member.to_s }
    end

    # --- Interface groups ------------------------------------------------

    getter add_groups = [] of String
    getter remove_groups = [] of String

    # Adds the interface to groups (`ifconfig … group dmz`). Names must not
    # end in a digit.
    def group(*names : String) : Nil
      names.each { |name| @add_groups << Group.check(name) }
    end

    # Takes the interface out of groups (`-group dmz`).
    def remove_group(*names : String) : Nil
      names.each { |name| @remove_groups << Group.check(name) }
    end

    # --- VXLAN (vxlan interfaces; see `Vxlan::Settings`) --------------------

    # The VXLAN changes recorded so far (nil when there are none).
    getter vxlan_settings : Vxlan::Settings? = nil

    private def vxlan : Vxlan::Settings
      @vxlan_settings ||= Vxlan::Settings.new
    end

    # The 24-bit segment id (`vxlanid 108`).
    def vxlan_id(vni : Int) : Nil
      vxlan.vni(vni)
    end

    # The tunnel's local address (`vxlanlocal`).
    def vxlan_local(address : String | IPAddress) : Nil
      vxlan.local(address)
    end

    # The remote end of a unicast tunnel (`vxlanremote`).
    def vxlan_remote(address : String | IPAddress) : Nil
      vxlan.remote(address)
    end

    # The multicast group of a multicast tunnel (`vxlangroup`).
    def vxlan_group(address : String | IPAddress) : Nil
      vxlan.group(address)
    end

    # The interface that carries the group's multicast (`vxlandev`).
    def vxlan_dev(interface : String | Interface) : Nil
      vxlan.device(interface)
    end

    # UDP ports (default 4789; `vxlanlocalport` / `vxlanremoteport`).
    def vxlan_local_port(port : Int) : Nil
      vxlan.local_port(port)
    end

    def vxlan_remote_port(port : Int) : Nil
      vxlan.remote_port(port)
    end

    # The source port range of outgoing packets (`vxlanportrange`).
    def vxlan_port_range(min : Int, max : Int) : Nil
      vxlan.port_range(min, max)
    end

    def vxlan_ttl(ttl : Int) : Nil
      vxlan.ttl(ttl)
    end

    # Learn MAC to remote mappings from received packets (`vxlanlearn`).
    def vxlan_learn(value : Bool = true) : Nil
      vxlan.learn(value)
    end

    # Forwarding table timeout in seconds and size (`vxlantimeout`,
    # `vxlanmaxaddr`).
    def vxlan_timeout(seconds : Int) : Nil
      vxlan.timeout(seconds)
    end

    def vxlan_max_addresses(count : Int) : Nil
      vxlan.max_entries(count)
    end

    # A static forwarding entry: frames for `mac` go to `address`.
    def vxlan_entry(mac : String | MACAddress, address : String | IPAddress) : Nil
      vxlan.entry(mac, address)
    end

    def remove_vxlan_entry(mac : String | MACAddress) : Nil
      vxlan.remove_entry(mac)
    end

    # Empties the forwarding table, static entries included.
    def vxlan_flush : Nil
      vxlan.flush
    end

    # --- WireGuard (wg interfaces; see `WireGuard::Settings`) ---------------

    # The WireGuard changes recorded so far (nil when there are none).
    getter wireguard_settings : WireGuard::Settings? = nil

    private def wireguard : WireGuard::Settings
      @wireguard_settings ||= WireGuard::Settings.new
    end

    # The tunnel's private key (a `WireGuard::Key` or base64).
    def private_key(key : WireGuard::Key | String) : Nil
      wireguard.private_key(key)
    end

    def listen_port(port : Int) : Nil
      wireguard.listen_port(port)
    end

    def fwmark(value : Int) : Nil
      wireguard.fwmark(value)
    end

    # Adds or changes a WireGuard peer (see `WireGuard::Settings#peer`).
    def peer(public_key : WireGuard::Key | String, **options) : Nil
      wireguard.peer(public_key, **options)
    end

    def remove_peer(public_key : WireGuard::Key | String) : Nil
      wireguard.remove_peer(public_key)
    end

    # Removes WireGuard peers not declared in this block.
    def replace_peers(value : Bool = true) : Nil
      wireguard.replace_peers(value)
    end

    # Applies a wg(8) / wg-quick(8) configuration file: its keys, port and
    # peers (replacing other peers), and its `Address` and `MTU` lines.
    # A file with keys must be mode 0600 and not a symlink (see
    # `WireGuard::Settings.load`; `check_permissions: false` skips the mode
    # and owner check).
    def wireguard_config(path : String | Path, check_permissions : Bool = true) : Nil
      settings = WireGuard::Settings.load(path, check_permissions: check_permissions)
      settings.mtu.try { |value| mtu(value) }
      settings.addresses.each { |address| @add_addresses << address }
      @wireguard_settings = settings
    end

    # --- pfsync (see `PfSync::Settings`) --------------------------------------

    # The pfsync changes recorded so far (nil when there are none).
    getter pfsync_settings : PfSync::Settings? = nil

    private def pfsync : PfSync::Settings
      @pfsync_settings ||= PfSync::Settings.new
    end

    # The interface pfsync sends states on (nil stops synchronising).
    def syncdev(value : (String | Interface)?) : Nil
      pfsync.syncdev(value)
    end

    # Where pfsync sends states: a unicast host or a multicast group (nil:
    # the default group).
    def syncpeer(value : (String | IPAddress)?) : Nil
      pfsync.syncpeer(value)
    end

    # Updates of one state before pfsync sends them (0..255).
    def maxupd(value : Int) : Nil
      pfsync.maxupd(value)
    end

    # Hold a new state's first packet until the peer acknowledged it.
    def defer(value : Bool = true) : Nil
      pfsync.defer(value)
    end

    # The pfsync message format: 0, 1301, 1400 or 1500.
    def pfsync_version(value : Int) : Nil
      pfsync.pfsync_version(value)
    end

    # vxlan(4) only changes its id, addresses and ports while down, and a
    # block like `down; vxlan_id 109; up` has to keep that order.
    private def apply_tunnels(iface : Interface) : Nil
      vxlan_config = @vxlan_settings
      if vxlan_config && !vxlan_config.empty?
        iface.down if @down_first && iface.up?
        iface.configure_vxlan(vxlan_config)
      end
      wireguard_config = @wireguard_settings
      iface.configure_wireguard(wireguard_config) if wireguard_config && !wireguard_config.empty?
      pfsync_config = @pfsync_settings
      iface.configure_pfsync(pfsync_config) if pfsync_config && !pfsync_config.empty?
    end

    # :nodoc:
    def apply(iface : Interface) : Interface
      if new_name = @new_name
        iface.rename(new_name) unless new_name == iface.name
      end
      @mtu_value.try { |value| iface.mtu = value }
      @mac_value.try { |value| iface.mac = value }
      iface.description = @description_value if @description_set
      @remove_members.each { |member| iface.remove_member(member) }
      @add_members.each { |member| iface.add_member(member) }
      apply_bridge(iface)
      apply_bridge_vlans(iface)
      @remove_groups.each { |group| iface.remove_group(group) }
      @add_groups.each { |group| iface.add_group(group) unless iface.in_group?(group) }
      apply_tunnels(iface)
      @remove_addresses.each { |address| iface.remove_address(address) }
      @add_addresses.each { |address| iface.add_address(address) }
      case @state
      when true  then iface.up
      when false then iface.down
      end
      iface.reload
    end
  end

  # Creates a cloned interface of `kind` (`:bridge`, `:tap`, `:lo`, `:vlan`,
  # `:gif`, `:wg`, …) and applies the block's settings, like
  # `ifconfig bridge create name vmswitch mtu 9000 addm tap0 up`. If a
  # setting fails, the new interface is destroyed again. A `:vlan` needs
  # `vlan:` (the tag) and `parent:`. For `:epair` use `Net.epair`.
  #
  # `kind` also selects the kernel module `if_<kind>` that is loaded, so
  # only the kinds of `KNOWN_KINDS` are accepted; any other raises
  # `InvalidError` unless you pass `unknown_kind: true` (never do that
  # with a string that comes from outside).
  def self.create(kind : Symbol | String, vlan : Int? = nil, parent : String | Interface? = nil, unknown_kind : Bool = false) : Interface
    create(kind, vlan, parent, unknown_kind: unknown_kind) { }
  end

  def self.create(kind : Symbol | String, vlan : Int? = nil, parent : String | Interface? = nil, unknown_kind : Bool = false, &) : Interface
    spec = Spec.new
    with spec yield spec
    kind = kind.to_s
    raise InvalidError.new("create", "use Net.epair for epair interfaces") if kind == "epair"
    tag = nil
    if kind == "vlan"
      raise InvalidError.new("create", "a vlan needs vlan: (1..4094) and parent:") unless vlan && parent && 0 < vlan < 4095
      parent_iface = parent.is_a?(Interface) ? parent : interface(parent)
      tag = {vlan.to_u16, parent_iface.index}
    end
    # pfsync(4) has a single interface that exists as soon as the module is
    # loaded and cannot be created or destroyed (EINVAL): "creating" it
    # configures `pfsync0`.
    if kind == "pfsync"
      Kld.ensure_loaded("pfsync") rescue nil
      return spec.apply(interface("pfsync0"))
    end
    iface = interface(clone(kind, tag, unknown_kind))
    begin
      spec.apply(iface)
    rescue ex
      iface.destroy rescue nil
      raise ex
    end
  end

  # Creates an epair (two interfaces connected like a cable, `epairNa` /
  # `epairNb`). Destroying either side destroys both. Configure each side
  # with `Interface#update`.
  def self.epair : {Interface, Interface}
    a_name = clone("epair")
    b_name = a_name.rchop('a') + "b"
    {interface(a_name), interface(b_name)}
  end

  # The settings of the block applied to an existing interface.
  class Interface
    def update(&) : self
      spec = Spec.new
      with spec yield spec
      spec.apply(self)
    end
  end
end
