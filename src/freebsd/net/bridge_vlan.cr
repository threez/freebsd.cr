module FreeBSD::Net
  # The VLAN settings of one bridge member, with VLAN filtering on
  # (`ifconfig bridge0` shows them as `untagged` and `tagged`).
  record BridgeMemberVlans,
    # The VLAN untagged frames belong to (PVID), nil when there is none.
    untagged : UInt16?,
    # The VLANs passed tagged, ascending.
    tagged : Array(UInt16),
    # Whether 802.1ad (Q-in-Q) frames are allowed.
    qinq : Bool,
    # The tag protocol: 0x8100 (802.1Q) or 0x88a8 (802.1ad).
    protocol : UInt16

  # :nodoc:
  module BridgeVlan
    VLANFILTER =    0x1_u32
    DEFQINQ    =    0x2_u32
    OP_SET     =       1_u8
    OP_ADD     =       2_u8
    OP_DEL     =       3_u8
    DOT1Q      = 0x8100_u16
    DOT1AD     = 0x88a8_u16

    def self.check_vid(what : String, vid : Int, allow_zero : Bool = false) : UInt16
      min = allow_zero ? 0 : 1
      unless min <= vid <= 4094
        raise InvalidError.new("bridge", "#{what} must be #{min}..4094, not #{vid}")
      end
      vid.to_u16
    end

    def self.protocol(value : Symbol | Int) : UInt16
      case value
      when :dot1q, :"802.1q", DOT1Q    then DOT1Q
      when :dot1ad, :"802.1ad", DOT1AD then DOT1AD
      else                                  raise InvalidError.new("bridge", "unknown VLAN protocol #{value.inspect} (use :dot1q or :dot1ad)")
      end
    end

    # Fills a request's bitset from VLAN ids and ranges.
    def self.fill(request : LibNet::IfbifVlanReq*, vlans : Enumerable(Int)) : Nil
      # `request.value.set[i] |= …` would change a copy: fill a local set.
      set = request.value.set
      vlans.each do |vid|
        id = check_vid("tagged VLAN", vid)
        set[id // 64] |= 1_u64 << (id % 64)
      end
      request.value.set = set
    end
  end

  class Interface
    # True when the bridge filters by VLAN (`ifconfig bridge0 vlanfilter`).
    def bridge_vlan_filtering? : Bool
      require_bridge!
      bridge_param(IOC::BRDGGFLAGS) & BridgeVlan::VLANFILTER != 0
    end

    # True when members allow Q-in-Q frames unless told otherwise
    # (`defqinq`).
    def bridge_default_qinq? : Bool
      require_bridge!
      bridge_param(IOC::BRDGGFLAGS) & BridgeVlan::DEFQINQ != 0
    end

    # The PVID new members get (`defuntagged`), nil when none.
    def bridge_default_pvid : UInt16?
      require_bridge!
      pvid = bridge_param(IOC::BRDGGDEFPVID).to_u16!
      pvid.zero? ? nil : pvid
    end

    # Turns VLAN filtering on or off (`ifconfig bridge0 vlanfilter` /
    # `-vlanfilter`), whether new members allow Q-in-Q (`defqinq`) and the
    # PVID they get (`defuntagged 10`, 0: none). Settings not given are
    # kept.
    def configure_bridge_vlans(*, filtering : Bool? = nil, default_qinq : Bool? = nil, default_pvid : Int? = nil) : Nil
      require_bridge!
      BridgeVlan.check_vid("default_pvid", default_pvid, allow_zero: true) if default_pvid
      unless filtering.nil? && default_qinq.nil?
        flags = bridge_param(IOC::BRDGGFLAGS)
        flags = filtering ? flags | BridgeVlan::VLANFILTER : flags & ~BridgeVlan::VLANFILTER unless filtering.nil?
        flags = default_qinq ? flags | BridgeVlan::DEFQINQ : flags & ~BridgeVlan::DEFQINQ unless default_qinq.nil?
        set_bridge_param(IOC::BRDGSFLAGS, flags)
      end
      set_bridge_param(IOC::BRDGSDEFPVID, default_pvid.to_u32) if default_pvid
    end

    # A member's VLAN settings (see `BridgeMemberVlans`).
    def bridge_member_vlans(name : String | Interface) : BridgeMemberVlans
      member = bridge_member(name)
      request = vlan_request(name, 0_u8)
      bridge_ioctl(IOC::SIOCGDRVSPEC, IOC::BRDGGIFVLANSET, pointerof(request), sizeof(LibNet::IfbifVlanReq))
      tagged = [] of UInt16
      request.set.each_with_index do |word, index|
        next if word.zero?
        64.times { |bit| tagged << (index * 64 + bit).to_u16 if word.bit(bit) == 1 }
      end
      BridgeMemberVlans.new(member.pvid.zero? ? nil : member.pvid, tagged, member.flags.qinq?, member.vlan_protocol)
    end

    # Changes a member's VLANs (the tagged set is kept while VLAN filtering
    # is off and applies once it is on):
    #
    # - `untagged`: the PVID (`ifconfig bridge0 ifuntagged em0 10`; 0 for
    #   none, `-ifuntagged`)
    # - `tagged`: replaces the tagged set (`iftagged em0 20-30,40`)
    # - `add_tagged` / `remove_tagged`: changes it (`+iftagged`, `-iftagged`)
    # - `qinq`: allows 802.1ad frames (`qinq em0`)
    # - `protocol`: the tag protocol, `:dot1q` or `:dot1ad` (`ifvlanproto`)
    #
    # ```
    # bridge.configure_member_vlans("em0", untagged: 10, tagged: 20..30)
    # bridge.configure_member_vlans("em0", add_tagged: [40])
    # ```
    def configure_member_vlans(name : String | Interface, *, untagged : Int? = nil,
                               tagged : Enumerable(Int)? = nil,
                               add_tagged : Enumerable(Int)? = nil,
                               remove_tagged : Enumerable(Int)? = nil,
                               qinq : Bool? = nil, protocol : Symbol | Int? = nil) : BridgeMemberVlans
      if untagged
        request = member_request(name)
        request.pvid = BridgeVlan.check_vid("untagged VLAN", untagged, allow_zero: true)
        bridge_ioctl(IOC::SIOCSDRVSPEC, IOC::BRDGSIFPVID, pointerof(request), sizeof(LibNet::Ifbreq))
      end
      {tagged => BridgeVlan::OP_SET, add_tagged => BridgeVlan::OP_ADD, remove_tagged => BridgeVlan::OP_DEL}.each do |vlans, op|
        next if vlans.nil?
        vlan_set = vlan_request(name, op)
        BridgeVlan.fill(pointerof(vlan_set), vlans)
        bridge_ioctl(IOC::SIOCSDRVSPEC, IOC::BRDGSIFVLANSET, pointerof(vlan_set), sizeof(LibNet::IfbifVlanReq))
      end
      unless qinq.nil?
        request = member_request(name)
        bridge_ioctl(IOC::SIOCGDRVSPEC, IOC::BRDGGIFFLGS, pointerof(request), sizeof(LibNet::Ifbreq))
        flags = MemberFlags.new(request.ifsflags)
        request.ifsflags = (qinq ? flags | MemberFlags::Qinq : flags & ~MemberFlags::Qinq).value
        bridge_ioctl(IOC::SIOCSDRVSPEC, IOC::BRDGSIFFLGS, pointerof(request), sizeof(LibNet::Ifbreq))
      end
      if protocol
        request = member_request(name)
        request.vlanproto = BridgeVlan.protocol(protocol)
        bridge_ioctl(IOC::SIOCSDRVSPEC, IOC::BRDGSIFVLANPROTO, pointerof(request), sizeof(LibNet::Ifbreq))
      end
      bridge_member_vlans(name)
    end

    private def vlan_request(name : String | Interface, op : UInt8) : LibNet::IfbifVlanReq
      require_bridge!
      request = LibNet::IfbifVlanReq.new
      Net.copy_name(request.ifname.to_unsafe, name.is_a?(Interface) ? name.name : name)
      request.op = op
      request
    end
  end

  class Spec
    getter vlan_settings : NamedTuple(filtering: Bool?, default_qinq: Bool?, default_pvid: Int32?)? = nil
    getter member_vlans = {} of String => NamedTuple(untagged: Int32?, tagged: Array(Int32)?, qinq: Bool?)

    # Turns on VLAN filtering for the bridge (`vlanfilter`), with the
    # defaults for new members (`defuntagged`, `defqinq`).
    def vlan_filtering(on : Bool = true, *, default_pvid : Int32? = nil, default_qinq : Bool? = nil) : Nil
      BridgeVlan.check_vid("default_pvid", default_pvid, allow_zero: true) if default_pvid
      @vlan_settings = {filtering: on, default_qinq: default_qinq, default_pvid: default_pvid}
    end

    # A member's VLANs (`ifuntagged em0 10 iftagged em0 20-30`), applied after
    # the members are added.
    def member_vlans(name : String | Interface, *, untagged : Int32? = nil,
                     tagged : Enumerable(Int)? = nil, qinq : Bool? = nil) : Nil
      BridgeVlan.check_vid("untagged VLAN", untagged, allow_zero: true) if untagged
      ids = tagged.try(&.map(&.to_i32).to_a)
      ids.try &.each { |vid| BridgeVlan.check_vid("tagged VLAN", vid) }
      @member_vlans[name.to_s] = {untagged: untagged, tagged: ids, qinq: qinq}
    end

    # :nodoc:
    def apply_bridge_vlans(iface : Interface) : Nil
      @vlan_settings.try { |settings| iface.configure_bridge_vlans(**settings) }
      @member_vlans.each do |name, settings|
        iface.configure_member_vlans(name, untagged: settings[:untagged], tagged: settings[:tagged], qinq: settings[:qinq])
      end
    end
  end
end
