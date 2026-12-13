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
      @state = value
    end

    def down : Nil
      @state = false
    end

    # Adds addresses (`inet 192.0.2.1/24`, `inet6 2001:db8::1/64`).
    def address(*values : String) : Nil
      values.each { |value| @add_addresses << IPAddress.parse(value) }
    end

    def remove_address(*values : String) : Nil
      values.each { |value| @remove_addresses << IPAddress.parse(value) }
    end

    # Bridge members (`addm tap0`).
    def member(*names : String | Interface) : Nil
      names.each { |member| @add_members << member.to_s }
    end

    def remove_member(*names : String | Interface) : Nil
      names.each { |member| @remove_members << member.to_s }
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
  # `:gif`, …) and applies the block's settings, like
  # `ifconfig bridge create name vmswitch mtu 9000 addm tap0 up`. If a
  # setting fails, the new interface is destroyed again. A `:vlan` needs
  # `vlan:` (the tag) and `parent:`. For `:epair` use `Net.epair`.
  def self.create(kind : Symbol | String, vlan : Int? = nil, parent : String | Interface? = nil) : Interface
    create(kind, vlan, parent) { }
  end

  def self.create(kind : Symbol | String, vlan : Int? = nil, parent : String | Interface? = nil, &) : Interface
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
    iface = interface(clone(kind, tag))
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
