require "./api"

module FreeBSD::Services::PF
  # What the service may do: the anchor it owns, the guest network, the
  # ports it must not forward, how many forwards may exist, and the fixed
  # rules around them (written by this side, never by the client). Pure
  # checks and rule generation, no I/O. The default `Policy.new` is not
  # configured and denies everything.
  class Policy
    getter anchor : String?
    getter uplink : String
    getter bridge : String
    getter network : String
    getter gateway : String?
    getter max_forwards : Int32
    getter reserved_ports : Hash(Int32, String)
    getter guest_ports : Hash(String, Array(Int32))
    getter? nat_out : Bool
    getter? icmp_to_host : Bool
    getter? isolate_host : Bool
    getter? reassemble : Bool
    getter guest_taps : Regex?
    getter max_guests : Int32
    getter? block_ipv6 : Bool
    getter? fail_closed : Bool
    getter? block_tap_frames : Bool
    getter? protect_network : Bool
    getter? isolate_self : Bool
    getter? drop_broadcast : Bool
    getter main_conf : String
    getter network_base : UInt32
    getter network_prefix : Int32

    PROTOCOLS = {"tcp", "udp"}

    # *anchor*: the anchor the service owns. *uplink*: the interface to the
    # outside (NAT and `rdr` apply there), *bridge*: the guests' bridge,
    # *network*: the guest network (`"10.77.0.0/24"`), *gateway*: the host
    # address on the bridge (forwards may not point at it). *max_forwards*:
    # how many forwards may exist. *reserved_ports*: host ports that may not
    # be forwarded, with the reason ("used by DNS"). *guest_ports*: what
    # guests may reach on the host (`{"tcp" => [53], "udp" => [53, 67, 123]}`)
    # when *isolate_host* blocks the rest. *nat_out*: NAT for the network
    # (`nat on uplink`), *icmp_to_host*: guests may ping the host.
    # *main_conf*: the main rule set file `prepare` writes when it is missing.
    # *guest_taps*: the tap names `rules` accepts (nil: no per-tap filters, and
    # the bridge rules stay as they are), *max_guests*: how many guests may be
    # listed, *block_ipv6*: drop IPv6 on a guest's tap (right for an IPv4-only
    # network), *fail_closed*: drop everything entering through any other
    # interface of the group `tap` (a tap without rules is not left open; it
    # also hits taps of other programs). The filters only act with
    # `net.link.bridge.pfil_member=1` and `net.link.bridge.pfil_local_phys=1`.
    # *protect_network*: drop what enters the uplink for the guest network
    # (a LAN host that routes the network to the hypervisor could reach guests
    # without a forward); the forwards get `rdr pass` so they still work.
    # *isolate_self*: with *isolate_host*, block every address of the host
    # (`(self)`) instead of only the bridge's and the uplink's.
    # *drop_broadcast*: guests may not send to broadcast or multicast, except
    # DHCP requests.
    # *reassemble*: `set reassemble yes` in that file and in the running pf, so
    # fragments are collected before NAT looks for ports (without it a large
    # fragmented packet from a guest is lost). It is only applied to a main
    # rule set the service wrote; an operator's own file is left alone.
    # *block_tap_frames*: `ether block in quick on tap` in the main rule set.
    # The bridge hands the host an extra copy of a broadcast frame, which
    # arrives on the tap itself and passes the tap's rules, whatever the
    # bridge rules say (a guest reaches any UDP service of the host and the
    # limited broadcast); only that copy meets pf's Ethernet hook on a tap.
    # Frames for other guests and for the host take the bridge's path and are
    # not touched. It hits every interface of the group `tap`, also those of
    # other programs, so it is off by default.
    def initialize(@anchor : String? = nil, @uplink : String = "", @bridge : String = "", @network : String = "", # ameba:disable Metrics/CyclomaticComplexity
                   @gateway : String? = nil, @max_forwards : Int32 = 0,
                   @reserved_ports : Hash(Int32, String) = {} of Int32 => String,
                   @guest_ports : Hash(String, Array(Int32)) = {} of String => Array(Int32),
                   @nat_out : Bool = false, @icmp_to_host : Bool = false, @isolate_host : Bool = false,
                   @main_conf : String = "/etc/pf.conf", @reassemble : Bool = true,
                   @guest_taps : Regex? = nil, @max_guests : Int32 = 0, @block_ipv6 : Bool = true,
                   @fail_closed : Bool = false, @protect_network : Bool = false, @isolate_self : Bool = false,
                   @drop_broadcast : Bool = false, @block_tap_frames : Bool = false)
      @network_base = 0_u32
      @network_prefix = 0
      if anchor = @anchor
        raise ArgumentError.new("invalid anchor #{anchor.inspect}") unless anchor.matches?(/\A[A-Za-z0-9_\-]+(\/[A-Za-z0-9_\-]+)*\z/)
        [@uplink, @bridge].each { |name| raise ArgumentError.new("invalid interface #{name.inspect}") unless name.matches?(/\A[A-Za-z][A-Za-z0-9_]{0,14}\z/) }
        base, prefix = Policy.parse_network(@network) || raise ArgumentError.new("invalid network #{@network.inspect}")
        @network_base = base
        @network_prefix = prefix
        if gateway = @gateway
          addr = Policy.parse_ipv4(gateway) || raise ArgumentError.new("invalid gateway #{gateway.inspect}")
          raise ArgumentError.new("gateway is outside the network") unless inside?(addr)
        end
      end
      raise ArgumentError.new("negative max_forwards") if @max_forwards < 0
      raise ArgumentError.new("negative max_guests") if @max_guests < 0
      @guest_ports.each do |proto, ports|
        raise ArgumentError.new("guest_ports protocol #{proto.inspect}") unless PROTOCOLS.includes?(proto)
        ports.each { |port| raise ArgumentError.new("invalid guest port #{port}") unless 1 <= port <= 65535 }
      end
      @reserved_ports.each { |port, _| raise ArgumentError.new("invalid reserved port #{port}") unless 1 <= port <= 65535 }
    end

    # The anchor, `Denied("unconfigured")` without one.
    def anchor! : String
      @anchor || raise Api::Denied.new(reason: "unconfigured")
    end

    # `"a.b.c.d"` as a number, nil for anything else.
    def self.parse_ipv4(text : String) : UInt32?
      parts = text.split('.', remove_empty: false)
      return unless parts.size == 4
      value = 0_u32
      parts.each do |part|
        return unless part.matches?(/\A(0|[1-9][0-9]{0,2})\z/)
        octet = part.to_i
        return if octet > 255
        value = (value << 8) | octet.to_u32
      end
      value
    end

    # `"a.b.c.d/n"` as the network base and prefix, nil unless valid (host
    # bits set is invalid).
    def self.parse_network(text : String) : {UInt32, Int32}?
      address, _, prefix_text = text.partition('/')
      return unless prefix_text.matches?(/\A[0-9]{1,2}\z/)
      prefix = prefix_text.to_i
      return unless 8 <= prefix <= 30
      base = parse_ipv4(address) || return
      mask = ~0_u32 << (32 - prefix)
      return unless base & ~mask == 0
      {base, prefix}
    end

    def mask : UInt32
      ~0_u32 << (32 - @network_prefix)
    end

    # The directed broadcast address of the guest network (`"10.77.0.255"`).
    def broadcast_address : String
      value = @network_base | ~mask
      "#{value >> 24}.#{(value >> 16) & 255}.#{(value >> 8) & 255}.#{value & 255}"
    end

    # True when *address* (a number) is inside the guest network.
    def inside?(address : UInt32) : Bool
      (address & mask) == @network_base
    end

    # The forwards, checked: protocol, ports, address inside the network and
    # not its network, broadcast or gateway address, no reserved or
    # duplicated host port, at most `max_forwards`. Returns them unchanged.
    def check!(forwards : Array(Forward)) : Array(Forward)
      anchor!
      raise Api::LimitExceeded.new(limit: "forwards") if forwards.size > @max_forwards
      seen = Set({String, Int32}).new
      broadcast = @network_base | ~mask
      gateway = @gateway.try { |text| Policy.parse_ipv4(text) }
      forwards.each do |forward|
        raise Api::Invalid.new(reason: "protocol must be tcp or udp") unless PROTOCOLS.includes?(forward.proto)
        raise Api::Invalid.new(reason: "host port #{forward.host_port} is out of range (1..65535)") unless 1 <= forward.host_port <= 65535
        raise Api::Invalid.new(reason: "port #{forward.port} is out of range (1..65535)") unless 1 <= forward.port <= 65535
        if reason = @reserved_ports[forward.host_port]?
          raise Api::Invalid.new(reason: "host port #{forward.host_port} is #{reason}")
        end
        raise Api::Invalid.new(reason: "host port #{forward.host_port}/#{forward.proto} is forwarded twice") unless seen.add?({forward.proto, forward.host_port})
        check_address!(forward.address, broadcast, gateway)
      end
      forwards
    end

    private def check_address!(text : String, broadcast : UInt32, gateway : UInt32?) : UInt32
      address = Policy.parse_ipv4(text)
      raise Api::Invalid.new(reason: "address is not an IPv4 address") unless address
      raise Api::Invalid.new(reason: "address is outside the guest network #{@network}") unless inside?(address)
      raise Api::Invalid.new(reason: "address is the network address") if address == @network_base
      raise Api::Invalid.new(reason: "address is the broadcast address") if address == broadcast
      raise Api::Invalid.new(reason: "address is the gateway") if address == gateway
      address
    end

    # The guests, checked: `guest_taps` set, tap names match it, addresses
    # pass the checks of a forward's, each tap and address once, at most
    # `max_guests`. Returns them unchanged.
    def check_guests!(guests : Array(Guest)) : Array(Guest)
      anchor!
      pattern = @guest_taps
      raise Api::Denied.new(reason: "guest filters are off") if pattern.nil? && !guests.empty?
      raise Api::LimitExceeded.new(limit: "guests") if guests.size > @max_guests
      taps = Set(String).new
      addresses = Set(String).new
      broadcast = @network_base | ~mask
      gateway = @gateway.try { |text| Policy.parse_ipv4(text) }
      guests.each do |guest|
        match = pattern.try(&.match(guest.tap))
        raise Api::Invalid.new(reason: "tap is not an accepted tap name") unless guest.tap.bytesize <= 15 && match && match.begin == 0 && match.end == guest.tap.size
        address = check_address!(guest.address, broadcast, gateway)
        raise Api::Invalid.new(reason: "tap #{guest.tap} is listed twice") unless taps.add?(guest.tap)
        raise Api::Invalid.new(reason: "address #{guest.address} is listed twice") unless addresses.add?(address.to_s)
      end
      guests
    end

    # The anchor's rules: NAT out, one `rdr` per (checked) forward, and the
    # fixed filter rules on the bridge.
    def definition(forwards : Array(Forward), guests : Array(Guest) = [] of Guest) : ::FreeBSD::PF::Definition
      policy = self
      bound = !@guest_taps.nil?
      ::FreeBSD::PF.ruleset do
        nat on: policy.uplink, family: :inet, from: policy.network, nat_to: "(#{policy.uplink})" if policy.nat_out?
        forwards.each do |forward|
          rdr on: policy.uplink, proto: forward.proto, to: "(#{policy.uplink})", port: forward.host_port,
            rdr_to: forward.address, rdr_port: forward.port, pass: policy.protect_network?
        end
        block :in, quick: true, on: policy.uplink, family: :inet, to: policy.network if policy.protect_network?
        guests.each do |guest|
          pass :in, quick: true, on: guest.tap, family: :inet, proto: :udp, from: "0.0.0.0", from_port: 68,
            to: "255.255.255.255", port: 67, state: false
          block :in, quick: true, on: guest.tap, family: :inet, from: "!#{guest.address}"
          block :in, quick: true, on: guest.tap, family: :inet6 if policy.block_ipv6?
          pass :in, quick: true, on: guest.tap, state: false
        end
        block :in, quick: true, on: "tap" if policy.fail_closed? && bound
        if policy.isolate_host?
          policy.guest_ports.each do |proto, ports|
            pass :in, quick: true, on: policy.bridge, proto: proto, to: "(#{policy.bridge})", port: ports, if_bound: bound unless ports.empty?
          end
          pass :in, quick: true, on: policy.bridge, family: :inet, proto: :icmp, to: "(#{policy.bridge})", if_bound: bound if policy.icmp_to_host?
          if policy.isolate_self?
            block :in, quick: true, on: policy.bridge, to: "(self)"
          else
            block :in, quick: true, on: policy.bridge, to: "(#{policy.bridge})"
            block :in, quick: true, on: policy.bridge, to: "(#{policy.uplink})"
          end
        end
        if policy.drop_broadcast?
          pass :in, quick: true, on: policy.bridge, family: :inet, proto: :udp, from: "0.0.0.0", from_port: 68,
            to: "255.255.255.255", port: 67, state: false
          block :in, quick: true, on: policy.bridge, family: :inet, to: ["255.255.255.255", "224.0.0.0/4", policy.broadcast_address]
          block :in, quick: true, on: policy.bridge, family: :inet6, to: "ff00::/8"
        end
        pass :in, on: policy.bridge, if_bound: bound
        pass :out, on: policy.bridge, if_bound: bound
      end
    end

    # The main rule set the service writes when there is none: pass loopback
    # and call the anchor.
    def main_definition : ::FreeBSD::PF::Definition
      name = anchor!
      block_taps = @block_tap_frames
      ::FreeBSD::PF.ruleset do
        ether :block, :in, on: "tap", quick: true if block_taps
        nat_anchor name
        rdr_anchor name
        pass quick: true, on: "lo0"
        anchor name
      end
    end

    # `main_definition` as pf.conf text.
    def main_conf_text : String
      conf_text(@reassemble, @block_tap_frames)
    end

    # Every text a main rule set of this service may have: with and without
    # the reassemble line and the Ethernet rule (older versions wrote fewer
    # lines), so a file written by an older version, or with another option, is
    # still recognised and then rewritten.
    def main_conf_texts : Array(String)
      [conf_text(true, false), conf_text(false, false), conf_text(true, true), conf_text(false, true)]
    end

    private def conf_text(reassemble : Bool, block_taps : Bool) : String
      name = anchor!
      options = reassemble ? "set reassemble yes\n" : ""
      options += "ether block in quick on tap\n" if block_taps
      "set skip on lo0\n#{options}nat-anchor \"#{name}\"\nrdr-anchor \"#{name}\"\nanchor \"#{name}\"\n"
    end
  end
end
