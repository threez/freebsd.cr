module FreeBSD::Net
  # Flags of a bridge member (`IFBIF_*`, `ifconfig bridge0` member flags).
  @[Flags]
  enum MemberFlags : UInt32
    Learning  = 0x0001 # learns source addresses
    Discover  = 0x0002 # gets packets for unknown destinations
    Stp       = 0x0004 # takes part in spanning tree
    Span      = 0x0008 # a span port (read-only)
    Sticky    = 0x0010 # learned addresses do not age out
    Edge      = 0x0020 # STP edge port
    AutoEdge  = 0x0040 # detect edge ports automatically
    Ptp       = 0x0080 # STP point to point link
    AutoPtp   = 0x0100 # detect point to point links automatically
    AdminEdge = 0x0200 # edge set by the administrator (read-only)
    AdminCost = 0x0400 # path cost set by the administrator (read-only)
    Private   = 0x0800 # private ports do not forward to each other
    Qinq      = 0x1000 # allows 802.1ad Q-in-Q frames (VLAN filtering)
  end

  # STP port state of a member.
  enum StpState : UInt8
    Disabled   = 0
    Listening  = 1
    Learning   = 2
    Forwarding = 3
    Blocking   = 4
    Discarding = 5
  end

  # STP port role of a member.
  enum StpRole : UInt8
    Disabled   = 0
    Root       = 1
    Designated = 2
    Alternate  = 3
    Backup     = 4
  end

  # Spanning tree protocol of a bridge (`proto stp` / `proto rstp`).
  enum StpProtocol : UInt8
    Stp  = 0
    Rstp = 2
  end

  # A bridge member as `ifconfig bridge0` shows it.
  record BridgeMember,
    name : String,
    flags : MemberFlags,
    port : UInt8,
    # STP port priority (0..240, steps of 16) and path cost
    priority : UInt8,
    path_cost : UInt32,
    stp_protocol : StpProtocol,
    stp_state : StpState,
    stp_role : StpRole,
    # learned addresses, and the limit (0: none, `ifmaxaddr`)
    addresses : UInt32,
    max_addresses : UInt32,
    # the untagged VLAN (PVID, 0: none) and the tag protocol (0x8100
    # 802.1Q, 0x88a8 802.1ad), used with VLAN filtering
    pvid : UInt16 = 0_u16,
    vlan_protocol : UInt16 = 0x8100_u16 do
    def stp? : Bool
      flags.stp?
    end
  end

  # A bridge's spanning tree and address cache settings, and its STP state
  # (`ifconfig bridge0`).
  record BridgeStatus,
    protocol : StpProtocol,
    priority : UInt16,
    hello_time : UInt8,
    forward_delay : UInt8,
    max_age : UInt8,
    hold_count : UInt8,
    # this bridge's id and the root bridge's (MAC and priority)
    id : MACAddress,
    root_id : MACAddress,
    root_priority : UInt16,
    root_port : UInt16,
    root_cost : UInt32,
    # address cache size (`maxaddr`) and timeout in seconds (`timeout`)
    cache_size : UInt32,
    cache_timeout : UInt32

  # An entry of a bridge's address cache (`ifconfig bridge0 addr`).
  record BridgeAddress, member : String, mac : MACAddress, static : Bool, sticky : Bool, vlan : UInt16, expire : UInt64

  class Interface
    # Pins *mac* to the member *member* (`ifconfig bridge0 static tap0
    # 02:00:00:00:00:01`). A static entry never ages out and is not moved by
    # learning; with a private port it ties a guest's address to its port.
    def add_static_address(member : String | Interface, mac : MACAddress | String) : Nil
      request = address_request(member, mac)
      request.flags = 0x01_u8 # IFBAF_STATIC
      bridge_ioctl(IOC::SIOCSDRVSPEC, IOC::BRDGSADDR, pointerof(request), sizeof(LibNet::Ifbareq))
    end

    # Removes *mac* from the address cache (`ifconfig bridge0 deladdr
    # 02:00:00:00:00:01`), static or learned. Raises `NotFoundError` when
    # there is no such entry.
    def delete_address(mac : MACAddress | String) : Nil
      request = address_request(nil, mac)
      bridge_ioctl(IOC::SIOCSDRVSPEC, IOC::BRDGDADDR, pointerof(request), sizeof(LibNet::Ifbareq))
    end

    # The address cache (`ifconfig bridge0 addr`): learned and static entries.
    def bridge_addresses : Array(BridgeAddress)
      require_bridge!
      capacity = 64
      loop do
        buffer = Slice(LibNet::Ifbareq).new(capacity) { LibNet::Ifbareq.new }
        conf = LibNet::Ifbaconf.new
        conf.len = (capacity * sizeof(LibNet::Ifbareq)).to_u32
        conf.buf = buffer.to_unsafe.as(Void*)
        bridge_ioctl(IOC::SIOCGDRVSPEC, IOC::BRDGRTS, pointerof(conf), sizeof(LibNet::Ifbaconf))
        count = conf.len // sizeof(LibNet::Ifbareq)
        if count >= capacity
          capacity *= 4
          next
        end
        return buffer[0, count].map do |entry|
          type = entry.flags & 0x03
          BridgeAddress.new(Net.read_name(entry.ifsname.to_unsafe), MACAddress.new(Bytes.new(6) { |i| entry.dst[i] }),
            type == 0x01, type == 0x02, entry.vlan, entry.expire)
        end.to_a
      end
    end

    # :nodoc:
    def address_request(member : String | Interface | Nil, mac : MACAddress | String) : LibNet::Ifbareq
      require_bridge!
      address = mac.is_a?(String) ? MACAddress.parse(mac) : mac
      request = LibNet::Ifbareq.new
      if member
        Net.copy_name(request.ifsname.to_unsafe, member.is_a?(Interface) ? member.name : member)
      end
      address.bytes.each_with_index { |byte, index| request.dst[index] = byte }
      request
    end

    # Members with their flags, STP state and limits.
    def bridge_members : Array(BridgeMember)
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
        return buffer[0, count].map { |entry| Interface.bridge_member(entry) }.to_a
      end
    end

    # One member. Raises `NotFoundError` if `name` is not a member.
    def bridge_member(name : String | Interface) : BridgeMember
      request = member_request(name)
      bridge_ioctl(IOC::SIOCGDRVSPEC, IOC::BRDGGIFFLGS, pointerof(request), sizeof(LibNet::Ifbreq))
      Interface.bridge_member(request)
    end

    # :nodoc:
    def self.bridge_member(entry : LibNet::Ifbreq) : BridgeMember
      BridgeMember.new(Net.read_name(entry.ifsname.to_unsafe), MemberFlags.new(entry.ifsflags), entry.portno,
        entry.priority, entry.path_cost, StpProtocol.from_value?(entry.proto) || StpProtocol::Rstp,
        StpState.from_value?(entry.state) || StpState::Disabled, StpRole.from_value?(entry.role) || StpRole::Disabled,
        entry.addrcnt, entry.addrmax, entry.pvid, entry.vlanproto)
    end

    # Changes a member's settings (`ifconfig bridge0 stp tap0 edge tap0
    # ifpriority tap0 64 …`). Flags not given keep their value. `path_cost`
    # 0 returns to the automatic cost; `max_addresses` 0 removes the limit.
    def configure_member(name : String | Interface, *, stp : Bool? = nil, edge : Bool? = nil,
                         autoedge : Bool? = nil, ptp : Bool? = nil, autoptp : Bool? = nil,
                         learning : Bool? = nil, discover : Bool? = nil, sticky : Bool? = nil,
                         private_port : Bool? = nil, priority : Int? = nil, path_cost : Int? = nil,
                         max_addresses : Int? = nil) : BridgeMember
      Bridge.check_member(priority, path_cost, max_addresses)
      changes = {MemberFlags::Stp => stp, MemberFlags::Edge => edge, MemberFlags::AutoEdge => autoedge,
                 MemberFlags::Ptp => ptp, MemberFlags::AutoPtp => autoptp, MemberFlags::Learning => learning,
                 MemberFlags::Discover => discover, MemberFlags::Sticky => sticky, MemberFlags::Private => private_port}
      unless changes.values.all?(Nil)
        request = member_request(name)
        bridge_ioctl(IOC::SIOCGDRVSPEC, IOC::BRDGGIFFLGS, pointerof(request), sizeof(LibNet::Ifbreq))
        flags = MemberFlags.new(request.ifsflags)
        changes.each do |flag, value|
          next if value.nil?
          flags = value ? (flags | flag) : (flags & ~flag)
        end
        request.ifsflags = flags.value
        bridge_ioctl(IOC::SIOCSDRVSPEC, IOC::BRDGSIFFLGS, pointerof(request), sizeof(LibNet::Ifbreq))
      end
      if priority
        request = member_request(name)
        request.priority = priority.to_u8
        bridge_ioctl(IOC::SIOCSDRVSPEC, IOC::BRDGSIFPRIO, pointerof(request), sizeof(LibNet::Ifbreq))
      end
      if path_cost
        request = member_request(name)
        request.path_cost = path_cost.to_u32
        bridge_ioctl(IOC::SIOCSDRVSPEC, IOC::BRDGSIFCOST, pointerof(request), sizeof(LibNet::Ifbreq))
      end
      if max_addresses
        request = member_request(name)
        request.addrmax = max_addresses.to_u32
        bridge_ioctl(IOC::SIOCSDRVSPEC, IOC::BRDGSIFAMAX, pointerof(request), sizeof(LibNet::Ifbreq))
      end
      bridge_member(name)
    end

    # :nodoc:
    def member_request(name : String | Interface) : LibNet::Ifbreq
      require_bridge!
      request = LibNet::Ifbreq.new
      Net.copy_name(request.ifsname.to_unsafe, name.is_a?(Interface) ? name.name : name)
      request
    end

    # The bridge's spanning tree settings and state, and its address cache.
    def bridge_status : BridgeStatus
      require_bridge!
      params = LibNet::Ifbropreq.new
      bridge_ioctl(IOC::SIOCGDRVSPEC, IOC::BRDGPARAM, pointerof(params), sizeof(LibNet::Ifbropreq))
      cache = bridge_param(IOC::BRDGGCACHE)
      timeout = bridge_param(IOC::BRDGGTO)
      BridgeStatus.new(StpProtocol.from_value?(params.protocol) || StpProtocol::Rstp, params.priority,
        params.hellotime, params.fwddelay, params.maxage, params.holdcount, Bridge.mac(params.bridgeid),
        Bridge.mac(params.designated_root), (params.designated_root >> 48).to_u16!, params.root_port & 0xfff,
        params.root_path_cost, cache, timeout)
    end

    # Changes the bridge's spanning tree settings (`ifconfig bridge0 proto
    # rstp priority 4096 hellotime 1 fwddelay 10 maxage 15 holdcnt 3`) and
    # address cache (`maxaddr`, `timeout`). Settings not given are kept.
    def configure_bridge(*, protocol : Symbol | StpProtocol? = nil, priority : Int? = nil,
                         hello_time : Int? = nil, forward_delay : Int? = nil, max_age : Int? = nil,
                         hold_count : Int? = nil, cache_size : Int? = nil, cache_timeout : Int? = nil) : BridgeStatus
      require_bridge!
      proto = Bridge.protocol(protocol)
      Bridge.check_bridge(priority, hello_time, forward_delay, max_age, hold_count)
      set_bridge_param(IOC::BRDGSPROTO, proto.value.to_u32) if proto
      set_bridge_param(IOC::BRDGSPRI, priority.to_u32) if priority
      set_bridge_param(IOC::BRDGSHT, hello_time.to_u32) if hello_time
      set_bridge_param(IOC::BRDGSFD, forward_delay.to_u32) if forward_delay
      set_bridge_param(IOC::BRDGSMA, max_age.to_u32) if max_age
      set_bridge_param(IOC::BRDGSTXHC, hold_count.to_u32) if hold_count
      set_bridge_param(IOC::BRDGSCACHE, cache_size.to_u32) if cache_size
      set_bridge_param(IOC::BRDGSTO, cache_timeout.to_u32) if cache_timeout
      bridge_status
    end

    # The kernel reads ifbrparam as a union of 8, 16 and 32 bit fields at
    # offset 0, so narrower values go in the first bytes.
    # :nodoc:
    def set_bridge_param(command : Int, value : UInt32) : Nil
      param = LibNet::Ifbrparam.new
      bytes = Bytes.new(pointerof(param).as(UInt8*), sizeof(LibNet::Ifbrparam))
      case command
      when IOC::BRDGSPRI, IOC::BRDGSDEFPVID
        IO::ByteFormat::SystemEndian.encode(value.to_u16, bytes[0, 2])
      when IOC::BRDGSCACHE, IOC::BRDGSTO, IOC::BRDGSFLAGS
        IO::ByteFormat::SystemEndian.encode(value, bytes)
      else
        bytes[0] = value.to_u8
      end
      bridge_ioctl(IOC::SIOCSDRVSPEC, command, pointerof(param), sizeof(LibNet::Ifbrparam))
    end

    # :nodoc:
    def bridge_param(command : Int) : UInt32
      param = LibNet::Ifbrparam.new
      bridge_ioctl(IOC::SIOCGDRVSPEC, command, pointerof(param), sizeof(LibNet::Ifbrparam))
      param.value
    end
  end

  # :nodoc:
  # Value checks with bridgestp(4)'s limits, so a bad value fails before
  # the kernel masks or refuses it.
  module Bridge
    def self.protocol(value : Symbol | StpProtocol?) : StpProtocol?
      case value
      when nil         then nil
      when StpProtocol then value
      when :stp        then StpProtocol::Stp
      when :rstp       then StpProtocol::Rstp
      else                  raise InvalidError.new("bridge", "unknown STP protocol #{value.inspect} (use :stp or :rstp)")
      end
    end

    def self.check_bridge(priority, hello_time, forward_delay, max_age, hold_count) : Nil
      check("priority", priority, 0, 61440, 4096)
      check("hello_time", hello_time, 1, 2)
      check("forward_delay", forward_delay, 4, 30)
      check("max_age", max_age, 6, 40)
      check("hold_count", hold_count, 1, 10)
    end

    def self.check_member(priority, path_cost, max_addresses) : Nil
      check("member priority", priority, 0, 240, 16)
      check("path_cost", path_cost, 0, 200_000_000)
      check("max_addresses", max_addresses, 0, UInt32::MAX.to_i64)
    end

    private def self.check(what : String, value : Int?, min : Int, max : Int, step : Int = 1) : Nil
      return if value.nil?
      unless min <= value <= max && value % step == 0
        step_text = step > 1 ? " in steps of #{step}" : ""
        raise InvalidError.new("bridge", "#{what} must be #{min}..#{max}#{step_text}, not #{value}")
      end
    end

    # The MAC part of a bridge id (priority in the top 16 bits).
    def self.mac(id : UInt64) : MACAddress
      MACAddress.new(Bytes.new(6) { |index| (id >> (40 - index * 8)).to_u8! })
    end
  end

  class Spec
    getter member_settings = {} of String => NamedTuple(stp: Bool?, edge: Bool?, autoedge: Bool?, ptp: Bool?,
      autoptp: Bool?, learning: Bool?, discover: Bool?, sticky: Bool?, private_port: Bool?, priority: Int32?,
      path_cost: Int32?, max_addresses: Int32?)
    getter bridge_settings : NamedTuple(protocol: StpProtocol?, priority: Int32?, hello_time: Int32?,
      forward_delay: Int32?, max_age: Int32?, hold_count: Int32?, cache_size: Int32?, cache_timeout: Int32?)? = nil

    # Adds a bridge member with its settings (`addm tap0 stp tap0 edge
    # tap0 ifpriority tap0 64`).
    def member(name : String | Interface, *, stp : Bool? = nil, edge : Bool? = nil, autoedge : Bool? = nil,
               ptp : Bool? = nil, autoptp : Bool? = nil, learning : Bool? = nil, discover : Bool? = nil,
               sticky : Bool? = nil, private_port : Bool? = nil, priority : Int32? = nil, path_cost : Int32? = nil,
               max_addresses : Int32? = nil) : Nil
      Bridge.check_member(priority, path_cost, max_addresses)
      @add_members << name.to_s unless @add_members.includes?(name.to_s)
      @member_settings[name.to_s] = {stp: stp, edge: edge, autoedge: autoedge, ptp: ptp, autoptp: autoptp,
                                     learning: learning, discover: discover, sticky: sticky, private_port: private_port,
                                     priority: priority, path_cost: path_cost, max_addresses: max_addresses}
    end

    # Changes a member's settings without adding it.
    def configure_member(name : String | Interface, **settings) : Nil
      member(name, **settings)
      @add_members.delete(name.to_s)
    end

    # The bridge's spanning tree settings (`proto`, `priority`, `hellotime`,
    # `fwddelay`, `maxage`, `holdcnt`).
    def stp(protocol : Symbol | StpProtocol? = nil, priority : Int32? = nil, hello_time : Int32? = nil,
            forward_delay : Int32? = nil, max_age : Int32? = nil, hold_count : Int32? = nil) : Nil
      proto = Bridge.protocol(protocol)
      Bridge.check_bridge(priority, hello_time, forward_delay, max_age, hold_count)
      current = @bridge_settings
      @bridge_settings = {protocol: proto, priority: priority, hello_time: hello_time, forward_delay: forward_delay,
                          max_age: max_age, hold_count: hold_count,
                          cache_size: current.try(&.[:cache_size]), cache_timeout: current.try(&.[:cache_timeout])}
    end

    # The bridge's address cache (`maxaddr`, `timeout` in seconds).
    def cache(size : Int32? = nil, timeout : Int32? = nil) : Nil
      current = @bridge_settings
      @bridge_settings = {protocol: current.try(&.[:protocol]), priority: current.try(&.[:priority]),
                          hello_time: current.try(&.[:hello_time]), forward_delay: current.try(&.[:forward_delay]),
                          max_age: current.try(&.[:max_age]), hold_count: current.try(&.[:hold_count]),
                          cache_size: size, cache_timeout: timeout}
    end

    # :nodoc:
    def apply_bridge(iface : Interface) : Nil
      if settings = @bridge_settings
        iface.configure_bridge(**settings)
      end
      @member_settings.each do |name, options|
        iface.configure_member(name, **options)
      end
    end
  end
end
