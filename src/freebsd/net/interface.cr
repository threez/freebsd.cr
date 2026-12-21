module FreeBSD::Net
  # Interface flags (`IFF_*`).
  @[Flags]
  enum Flags : UInt32
    Up           =     0x1
    Broadcast    =     0x2
    Debug        =     0x4
    Loopback     =     0x8
    PointToPoint =    0x10
    Running      =    0x40
    NoArp        =    0x80
    Promisc      =   0x100
    AllMulti     =   0x200
    Simplex      =   0x800
    Multicast    =  0x8000
    PPromisc     = 0x20000
  end

  # :nodoc:
  module RT
    RTM_NEWLINK = 16_u16
    RTM_DELLINK = 17_u16
    RTM_GETLINK = 18_u16
    RTM_NEWADDR = 20_u16
    RTM_DELADDR = 21_u16
    RTM_GETADDR = 22_u16

    IFLA_ADDRESS     =  1
    IFLA_IFNAME      =  3
    IFLA_MTU         =  4
    IFLA_LINK        =  5
    IFLA_OPERSTATE   = 16
    IFLA_LINKINFO    = 18
    IFLA_IFALIAS     = 20
    IFLA_CARRIER     = 33
    IFLA_NEW_IFINDEX = 49
    IFLA_FREEBSD     = 64
    IFLA_INFO_KIND   =  1
    IFLA_INFO_DATA   =  2
    IFLA_VLAN_ID     =  1
    IFLAF_ORIG_NAME  =  1

    IFA_ADDRESS   = 1
    IFA_LOCAL     = 2
    IFA_BROADCAST = 4

    IFT_BRIDGE = 0xd1

    # A string attribute; a NUL byte in it raises `InvalidError`.
    def self.attr_string(io : IO, type : Int, value : String) : Nil
      FreeBSD::Netlink.attr_string(io, type, value)
    rescue ex : FreeBSD::Netlink::InvalidError
      raise InvalidError.new("netlink", ex.message || "NUL byte in string", Errno::EINVAL)
    end

    # ifinfomsg: family, pad, type, index, flags, change.
    def self.link_header(index : Int = 0, flags : UInt32 = 0_u32, change : UInt32 = 0_u32) : IO::Memory
      io = IO::Memory.new
      io.write_byte(0_u8)
      io.write_byte(0_u8)
      io.write_bytes(0_u16, IO::ByteFormat::SystemEndian)
      io.write_bytes(index.to_i32, IO::ByteFormat::SystemEndian)
      io.write_bytes(flags, IO::ByteFormat::SystemEndian)
      io.write_bytes(change, IO::ByteFormat::SystemEndian)
      io
    end

    # ifaddrmsg: family, prefixlen, flags, scope, index.
    def self.addr_header(family : Int, prefix : Int, index : Int) : IO::Memory
      io = IO::Memory.new
      io.write_byte(family.to_u8)
      io.write_byte(prefix.to_u8)
      io.write_byte(0_u8)
      io.write_byte(0_u8)
      io.write_bytes(index.to_u32, IO::ByteFormat::SystemEndian)
      io
    end

    def self.call(op : String, type : UInt16, flags : Int, payload : Bytes, subject : String? = nil,
                  & : UInt16, Bytes ->) : FreeBSD::Netlink::Ack?
      FreeBSD::Netlink.transact(FreeBSD::Netlink::NETLINK_ROUTE, type, flags, payload) { |reply_type, body| yield reply_type, body }
    rescue ex : FreeBSD::Netlink::Error
      raise Error.from_netlink(op, ex, subject)
    end

    def self.call(op : String, type : UInt16, flags : Int, payload : Bytes, subject : String? = nil) : FreeBSD::Netlink::Ack?
      call(op, type, flags, payload, subject) { }
    end
  end

  # A network interface (`ifconfig name`). Values are read when the object
  # is made; `#reload` reads them again. Changes go straight to the kernel.
  class Interface
    getter index : UInt32
    getter name : String
    getter flags : Flags
    getter mtu : UInt32
    # Link-level (MAC) address, if the interface has one.
    getter mac : MACAddress?
    getter description : String?
    # The interface type (`IFT_*`, e.g. 6 for Ethernet, 0xd1 for a bridge).
    getter type : UInt16
    # The name the interface was created with (before renames).
    getter original_name : String
    @vlan_id : UInt16?
    @parent_index : UInt32?
    # The cloner that made the interface (`IFLA_INFO_KIND`), if any.
    @cloner : String?
    getter? carrier : Bool

    def initialize(@index, @name, @flags, @mtu, @mac, @description, @type, @original_name, @vlan_id,
                   @parent_index, @carrier, @cloner = nil)
    end

    # :nodoc:
    def self.from_link(payload : Bytes) : Interface
      type = IO::ByteFormat::SystemEndian.decode(UInt16, payload[2, 2])
      index = IO::ByteFormat::SystemEndian.decode(UInt32, payload[4, 4])
      flags = IO::ByteFormat::SystemEndian.decode(UInt32, payload[8, 4])
      attrs = FreeBSD::Netlink.parse_attrs(payload[16..])
      find = ->(attr_type : Int32) { FreeBSD::Netlink.find(attrs, attr_type) }
      name = find.call(RT::IFLA_IFNAME).try(&.string) || "if#{index}"
      mac = find.call(RT::IFLA_ADDRESS).try { |attr| attr.data.size == 6 ? MACAddress.new(attr.data.dup) : nil }
      description = find.call(RT::IFLA_IFALIAS).try(&.string)
      original = find.call(RT::IFLA_FREEBSD).try { |attr| FreeBSD::Netlink.find(attr.nested, RT::IFLAF_ORIG_NAME).try(&.string) } || name
      vlan = find.call(RT::IFLA_LINKINFO).try do |attr|
        FreeBSD::Netlink.find(attr.nested, RT::IFLA_INFO_DATA).try { |data| FreeBSD::Netlink.find(data.nested, RT::IFLA_VLAN_ID).try(&.u16) }
      end
      parent = find.call(RT::IFLA_LINK).try(&.u32)
      parent = nil if parent == index || parent == 0
      carrier = find.call(RT::IFLA_CARRIER).try(&.u8) == 1
      cloner = find.call(RT::IFLA_LINKINFO).try { |attr| FreeBSD::Netlink.find(attr.nested, RT::IFLA_INFO_KIND).try(&.string) }
      new(index, name, Flags.new(flags), find.call(RT::IFLA_MTU).try(&.u32) || 0_u32, mac,
        description.try { |text| text.empty? ? nil : text }, type, original, vlan, parent, carrier, cloner)
    end

    # The kind of interface, from the name it was created with (`"bridge"`,
    # `"epair"`, `"tap"`, `"vlan"`, `"em"`, …).
    def kind : String
      @cloner || @original_name.sub(/\d+[ab]?\z/, "")
    end

    # A vlan's tag (nil for other interfaces).
    def vlan_id : UInt16?
      @vlan_id || vlan_config.try { |config| config[0] }
    end

    # The name of a vlan's parent interface.
    def parent : String?
      @parent_index.try { |index| Net.interfaces.find { |iface| iface.index == index }.try(&.name) } ||
        vlan_config.try { |config| config[1] }
    end

    # FreeBSD 15.1's netlink dump drops the vlan's own attributes (the
    # cloner's dump handler is overwritten in ifc_attach_cloner()), so the
    # tag and parent are asked for the way ifconfig(8) does: SIOCGETVLAN.
    private def vlan_config : {UInt16, String}?
      return unless kind == "vlan"
      config = LibNet::Vlanreq.new
      request = LibNet::Ifreq.new
      Net.copy_name(request.name.to_unsafe, @name)
      request.data = pointerof(config).as(Void*)
      Net.ioctl("SIOCGETVLAN", IOC::SIOCGETVLAN, pointerof(request), @name)
      {config.tag & 0x0fff, Net.read_name(config.parent.to_unsafe)}
    rescue Error
      nil
    end

    def up? : Bool
      @flags.up?
    end

    def running? : Bool
      @flags.running?
    end

    def loopback? : Bool
      @flags.loopback?
    end

    def bridge? : Bool
      @type == RT::IFT_BRIDGE
    end

    # Reads the interface again (by index, so renames are followed).
    # Raises `NotFoundError` when it is gone (destroyed, or moved to a jail).
    def reload : self
      fresh = Net.interfaces.find { |iface| iface.index == @index } ||
              raise NotFoundError.new("RTM_GETLINK", "interface #{@name} (index #{@index}) is gone")
      @name, @flags, @mtu, @mac, @description = fresh.name, fresh.flags, fresh.mtu, fresh.mac, fresh.description
      @carrier = fresh.carrier?
      self
    end

    # True while the interface exists here.
    def exists? : Bool
      Net.interfaces.any? { |iface| iface.index == @index }
    end

    # --- state -------------------------------------------------------------

    # `ifconfig name up`.
    def up : self
      set_up(true)
    end

    # `ifconfig name down`.
    def down : self
      set_up(false)
    end

    # Through SIOCSIFFLAGS like ifconfig: the driver's ioctl handler is
    # what starts it (wg(4) opens its sockets there, bridges and taps
    # initialize); rtnetlink's RTM_NEWLINK only flips IFF_UP.
    private def set_up(value : Bool) : self
      request = LibNet::IfreqFlags.new
      Net.copy_name(pointerof(request).as(UInt8*), @name) # ifr_name is first
      Net.ioctl("SIOCGIFFLAGS", IOC::SIOCGIFFLAGS, pointerof(request), @name)
      flags = (request.flags.to_u16!.to_u32 | (request.flagshigh.to_u16!.to_u32 << 16))
      flags = value ? flags | Flags::Up.value : flags & ~Flags::Up.value
      request.flags = (flags & 0xffff).to_u16!.to_i16!
      request.flagshigh = (flags >> 16).to_u16!.to_i16!
      Net.ioctl("SIOCSIFFLAGS", IOC::SIOCSIFFLAGS, pointerof(request), @name)
      reload
    end

    def mtu=(value : Int) : Int
      raise InvalidError.new("mtu", "invalid MTU #{value}") unless 0 < value <= UInt32::MAX
      modify { |io| FreeBSD::Netlink.attr_u32(io, RT::IFLA_MTU, value.to_u32) }
      value
    end

    # Sets the MAC address (`ifconfig name ether …`).
    def mac=(value : String | MACAddress) : MACAddress
      address = value.is_a?(MACAddress) ? value : MACAddress.parse(value)
      modify { |io| FreeBSD::Netlink.attr(io, RT::IFLA_ADDRESS, address.bytes) }
      address
    end

    # Sets the description (`ifconfig name description …`); `nil` or `""`
    # clears it.
    def description=(value : String?) : String?
      modify { |io| RT.attr_string(io, RT::IFLA_IFALIAS, value || "") }
      value
    end

    # Renames the interface (`ifconfig name name new`).
    def rename(new_name : String) : self
      request = LibNet::Ifreq.new
      Net.copy_name(request.name.to_unsafe, @name)
      Net.copy_name(Bytes.new(LibNet::IFNAMSIZ).to_unsafe, new_name)
      buffer = Bytes.new(LibNet::IFNAMSIZ)
      buffer.copy_from(new_name.to_unsafe, new_name.bytesize)
      request.data = buffer.to_unsafe.as(Void*)
      Net.ioctl("SIOCSIFNAME", IOC::SIOCSIFNAME, pointerof(request), @name)
      reload
    end

    # Destroys a cloned interface (`ifconfig name destroy`).
    def destroy : Nil
      RT.call("RTM_DELLINK", RT::RTM_DELLINK, FreeBSD::Netlink::NLM_F_ACK, RT.link_header(@index).to_slice, @name)
    end

    # The modification message: `change` selects which `flags` apply. The
    # kernel applies up/down and promiscuity from `flags` when `change` is
    # 0, so other changes send a bit it ignores (`IFF_DEBUG`).
    private def modify(flags : UInt32 = 0_u32, change : UInt32 = Flags::Debug.value, & : IO ->) : self
      payload = RT.link_header(@index, flags, change)
      yield payload
      RT.call("RTM_NEWLINK", RT::RTM_NEWLINK, FreeBSD::Netlink::NLM_F_ACK, payload.to_slice, @name)
      reload
    end

    private def modify(flags : UInt32, change : UInt32) : self
      modify(flags, change) { }
    end

    # --- addresses ---------------------------------------------------------

    # The interface's IPv4 and IPv6 addresses (`ifconfig name inet`).
    def addresses : Array(IPAddress)
      Net.addresses[@index]? || [] of IPAddress
    end

    # Adds an address (`ifconfig name inet 192.0.2.1/24 alias`).
    def add_address(address : String | IPAddress) : self
      change_address("RTM_NEWADDR", RT::RTM_NEWADDR,
        FreeBSD::Netlink::NLM_F_ACK | FreeBSD::Netlink::NLM_F_CREATE | FreeBSD::Netlink::NLM_F_EXCL, address)
    end

    # Removes an address (`ifconfig name inet 192.0.2.1 -alias`).
    def remove_address(address : String | IPAddress) : self
      change_address("RTM_DELADDR", RT::RTM_DELADDR, FreeBSD::Netlink::NLM_F_ACK, address)
    end

    private def change_address(op : String, type : UInt16, flags : Int, address : String | IPAddress) : self
      ip = IPAddress.parse(address)
      payload = RT.addr_header(ip.family, ip.prefix, @index)
      FreeBSD::Netlink.attr(payload, RT::IFA_LOCAL, ip.bytes)
      FreeBSD::Netlink.attr(payload, RT::IFA_ADDRESS, ip.bytes)
      RT.call(op, type, flags, payload.to_slice, "#{@name} #{ip}")
      self
    end

    # --- jails -------------------------------------------------------------

    # Moves the interface into a vnet jail (`ifconfig name vnet jail`).
    # It is gone from the host afterwards; get it back with
    # `Net.reclaim(name, jail)`.
    def move_to(jid : Int) : Nil
      request = LibNet::IfreqJid.new
      Net.copy_name(request.name.to_unsafe, @name)
      request.jid = jid.to_i32
      Net.ioctl("SIOCSIFVNET", IOC::SIOCSIFVNET, pointerof(request), @name)
    end

    # Accepts anything with a `jid` (a `FreeBSD::Jail::Handle`).
    def move_to(jail) : Nil
      move_to(jail.jid)
    end

    # --- bridges -----------------------------------------------------------

    # Names of the bridge's member interfaces (`ifconfig bridge0`).
    def members : Array(String)
      require_bridge!
      capacity = 16
      loop do
        buffer = Slice(LibNet::Ifbreq).new(capacity) { LibNet::Ifbreq.new }
        conf = LibNet::Ifbifconf.new
        conf.len = (capacity * sizeof(LibNet::Ifbreq)).to_u32
        conf.buf = buffer.to_unsafe.as(Void*)
        bridge_ioctl(IOC::SIOCGDRVSPEC, IOC::BRDGGIFS, pointerof(conf), sizeof(LibNet::Ifbifconf))
        count = conf.len // sizeof(LibNet::Ifbreq)
        if count >= capacity
          capacity *= 4
          next
        end
        return buffer[0, count].map { |entry| Net.read_name(entry.ifsname.to_unsafe) }.to_a
      end
    end

    # Adds a member (`ifconfig bridge0 addm tap0`).
    def add_member(member : String | Interface) : self
      member_ioctl(IOC::BRDGADD, member)
      self
    end

    # Removes a member (`ifconfig bridge0 deletem tap0`).
    def remove_member(member : String | Interface) : self
      member_ioctl(IOC::BRDGDEL, member)
      self
    end

    private def member_ioctl(command : Int, member : String | Interface) : Nil
      require_bridge!
      request = LibNet::Ifbreq.new
      Net.copy_name(request.ifsname.to_unsafe, member.is_a?(Interface) ? member.name : member)
      bridge_ioctl(IOC::SIOCSDRVSPEC, command, pointerof(request), sizeof(LibNet::Ifbreq))
    end

    # :nodoc:
    def bridge_ioctl(request : UInt64, command : Int, data : Pointer, size : Int) : Nil
      drv = LibNet::Ifdrv.new
      Net.copy_name(drv.name.to_unsafe, @name)
      drv.cmd = command.to_u64
      drv.len = size.to_u64
      drv.data = data.as(Void*)
      Net.ioctl(request == IOC::SIOCSDRVSPEC ? "SIOCSDRVSPEC" : "SIOCGDRVSPEC", request, pointerof(drv), @name)
    end

    private def require_bridge! : Nil
      raise InvalidError.new("bridge", "#{@name} is not a bridge") unless bridge?
    end

    def to_s(io : IO) : Nil
      io << @name
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Net::Interface " << @name << " index=" << @index << ' ' << @flags << " mtu=" << @mtu << '>'
    end
  end

  # Every interface (`ifconfig -l`), in index order.
  def self.interfaces : Array(Interface)
    {% unless flag?(:freebsd) %}
      raise UnsupportedPlatformError.new
    {% end %}
    list = [] of Interface
    RT.call("RTM_GETLINK", RT::RTM_GETLINK, FreeBSD::Netlink::NLM_F_DUMP, RT.link_header.to_slice) do |type, payload|
      list << Interface.from_link(payload) if type == RT::RTM_NEWLINK
    end
    list.sort_by!(&.index)
  end

  # The interface `name`, or nil.
  def self.interface?(name : String) : Interface?
    interfaces.find { |iface| iface.name == name }
  end

  def self.interface(name : String) : Interface
    interface?(name) || raise NotFoundError.new("RTM_GETLINK", "no interface #{name}")
  end

  def self.exists?(name : String) : Bool
    !interface?(name).nil?
  end

  # Every interface's addresses, by interface index.
  def self.addresses : Hash(UInt32, Array(IPAddress))
    result = {} of UInt32 => Array(IPAddress)
    RT.call("RTM_GETADDR", RT::RTM_GETADDR, FreeBSD::Netlink::NLM_F_DUMP, RT.addr_header(0, 0, 0).to_slice) do |type, payload|
      next unless type == RT::RTM_NEWADDR
      family = payload[0].to_i32
      prefix = payload[1].to_i32
      index = IO::ByteFormat::SystemEndian.decode(UInt32, payload[4, 4])
      attrs = FreeBSD::Netlink.parse_attrs(payload[8..])
      data = (FreeBSD::Netlink.find(attrs, RT::IFA_LOCAL) || FreeBSD::Netlink.find(attrs, RT::IFA_ADDRESS)).try(&.data)
      next unless data && (family == AF_INET || family == AF_INET6)
      (result[index] ||= [] of IPAddress) << IPAddress.new(family, data.dup, prefix)
    end
    result
  end

  # Takes an interface back from a vnet jail (`ifconfig name -vnet jail`).
  def self.reclaim(name : String, jid : Int) : Interface
    request = LibNet::IfreqJid.new
    copy_name(request.name.to_unsafe, name)
    request.jid = jid.to_i32
    ioctl("SIOCSIFRVNET", IOC::SIOCSIFRVNET, pointerof(request), name)
    interface(name)
  end

  # Accepts anything with a `jid` (a `FreeBSD::Jail::Handle`).
  def self.reclaim(name : String, jail) : Interface
    reclaim(name, jail.jid)
  end

  # :nodoc:
  # Cloners whose kernel module is not called `if_<kind>`.
  CLONE_MODULES = {"pfsync" => "pfsync", "openvpn" => "if_ovpn"}

  # The interface kinds `Net.create` accepts by default: the cloners FreeBSD
  # ships (`ifconfig -C`) plus the library's own `:ovpn` alias. Any other
  # kind needs `unknown_kind: true`, because the kind names the kernel
  # module `if_<kind>` that gets loaded.
  KNOWN_KINDS = %w[bridge tap tun epair lo vlan gif gre wg vxlan pfsync ovpn openvpn
    lagg disc edsc stf enc me ipsec vmnet pflog]

  # :nodoc:
  # Creates a cloned interface of `kind` ("bridge", "tap", "epair", …),
  # loading its kernel module first like ifconfig(8) does. Returns the
  # name the kernel chose. `kind` selects the kernel module `if_<kind>` to
  # load, so it must be one of `KNOWN_KINDS` (`InvalidError` otherwise)
  # unless `unknown_kind: true`; even then only the shape is checked.
  def self.clone(kind : String, vlan : {UInt16, UInt32}? = nil, unknown_kind : Bool = false) : String
    unless kind =~ /\A[a-z][a-z0-9_]*\z/ && kind.bytesize < LibNet::IFNAMSIZ
      raise InvalidError.new("create", "invalid interface kind #{kind.inspect}")
    end
    unless unknown_kind || KNOWN_KINDS.includes?(kind)
      raise InvalidError.new("create", "unknown interface kind #{kind.inspect} (not loading if_#{kind}); pass unknown_kind: true to allow it")
    end
    {% if flag?(:freebsd) %}
      # Not every kind has a module (some are built in), and without root
      # the module must be there already: creating then reports the error.
      begin
        Kld.ensure_loaded(CLONE_MODULES.fetch(kind, "if_#{kind}"))
      rescue Kld::Error
      end
    {% end %}
    # A vlan's parent goes in the header's ifi_index (if_vlan.c).
    payload = RT.link_header(vlan ? vlan[1] : 0)
    RT.attr_string(payload, RT::IFLA_IFNAME, kind)
    FreeBSD::Netlink.nested(payload, RT::IFLA_LINKINFO) do |info|
      RT.attr_string(info, RT::IFLA_INFO_KIND, kind)
      if vlan
        FreeBSD::Netlink.nested(info, RT::IFLA_INFO_DATA) do |data|
          FreeBSD::Netlink.attr_u16(data, RT::IFLA_VLAN_ID, vlan[0])
        end
      end
    end
    flags = FreeBSD::Netlink::NLM_F_ACK | FreeBSD::Netlink::NLM_F_CREATE | FreeBSD::Netlink::NLM_F_EXCL
    ack = RT.call("RTM_NEWLINK", RT::RTM_NEWLINK, flags, payload.to_slice, kind)
    ack.try { |result| FreeBSD::Netlink.find(result.cookie, RT::IFLA_IFNAME).try(&.string) } ||
      raise SystemError.new("RTM_NEWLINK", "the kernel did not say which #{kind} it created")
  end
end
