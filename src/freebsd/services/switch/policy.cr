require "./api"

module FreeBSD::Services::Switch
  # What the service may do: the bridge, how taps are tagged, which owner and
  # tap names are valid, how many taps may exist. Pure checks, no I/O. The
  # default `Policy.new` has no bridge and denies everything.
  class Policy
    getter bridge : String?
    getter address : String?
    getter description_prefix : String
    getter owner : Regex
    getter tap : Regex
    getter max_taps : Int32
    getter modules : Array(String)
    getter sysctls : Hash(String, Int32)
    getter? private_ports : Bool
    getter mac : Regex
    getter epair : Regex
    getter max_epairs : Int32
    getter ng_bridge : String?
    getter eiface : Regex
    getter max_eifaces : Int32

    BRIDGE_NAME = /\A[A-Za-z][A-Za-z0-9_]{0,14}\z/

    # *bridge*: the bridge interface (created by `prepare` when missing; up
    # to 15 characters), *address*: `"10.77.0.1/24"` or nil.
    # *description_prefix*: a tap of owner `x` carries `"#{prefix}x"`.
    # *private_ports*: every tap is a private port (guests cannot reach each
    # other directly) and `bind_tap` ties a tap to a MAC and an address.
    # *mac*: the pattern a bound MAC (lower case) must match entirely.
    # *epair*: the host side names accepted, *max_epairs*: how many epairs may
    # exist (0: none). *ng_bridge*: the netgraph bridge `eiface` uses (made by
    # `prepare`), *eiface*: the interface names accepted, *max_eifaces*: how
    # many may exist (0: none).
    # *owner*: the pattern owner names must match entirely. *tap*: the tap
    # names that are accepted. *modules* and *sysctls*: what `prepare` loads
    # and sets (names are checked as plain words).
    def initialize(@bridge : String? = nil, @address : String? = nil, @description_prefix : String = "",
                   @owner : Regex = /\A\z/, @tap : Regex = /\Atap\d+\z/, @max_taps : Int32 = 0,
                   @modules : Array(String) = [] of String, @sysctls : Hash(String, Int32) = {} of String => Int32,
                   @private_ports : Bool = false, @mac : Regex = /02(:[0-9a-f]{2}){5}/,
                   @epair : Regex = /epair\d+a/, @max_epairs : Int32 = 0,
                   @ng_bridge : String? = nil, @eiface : Regex = /ngeth\d+/, @max_eifaces : Int32 = 0)
      if name = @bridge
        raise ArgumentError.new("invalid bridge #{name.inspect}") unless BRIDGE_NAME.matches?(name)
      end
      raise ArgumentError.new("negative max_taps") if @max_taps < 0
      raise ArgumentError.new("negative max_epairs") if @max_epairs < 0
      raise ArgumentError.new("negative max_eifaces") if @max_eifaces < 0
      if name = @ng_bridge
        raise ArgumentError.new("invalid ng_bridge #{name.inspect}") unless name.matches?(/\A[A-Za-z][A-Za-z0-9_]{0,14}\z/)
      end
      raise ArgumentError.new("description_prefix has a control character") if @description_prefix.each_char.any?(&.ascii_control?)
      @modules.each { |mod| raise ArgumentError.new("invalid module #{mod.inspect}") unless mod.matches?(/\A[A-Za-z0-9_]+\z/) }
      @sysctls.each_key { |key| raise ArgumentError.new("invalid sysctl #{key.inspect}") unless key.matches?(/\A[A-Za-z0-9_.]+\z/) }
    end

    # The bridge name, `Denied("unconfigured")` without one.
    def bridge! : String
      @bridge || raise Api::Denied.new(reason: "unconfigured")
    end

    # *name* as an owner: matches `owner` entirely (and is not empty).
    def owner!(name : String) : String
      raise Api::Invalid.new(reason: "owner") if name.empty? || name.bytesize > 64 || !whole?(@owner, name)
      name
    end

    # *name* as a tap: matches `tap` entirely.
    def tap!(name : String) : String
      raise Api::Invalid.new(reason: "tap") unless name.bytesize <= 15 && whole?(@tap, name)
      name
    end

    # *name* as the host side of an epair: matches `epair` entirely.
    def epair!(name : String) : String
      raise Api::Invalid.new(reason: "epair") unless name.bytesize <= 15 && whole?(@epair, name) && name.ends_with?('a')
      name
    end

    # *name* as an eiface: matches `eiface` entirely.
    def eiface!(name : String) : String
      raise Api::Invalid.new(reason: "eiface") unless name.bytesize <= 15 && whole?(@eiface, name)
      name
    end

    # The netgraph bridge, `Denied("unconfigured")` without one.
    def ng_bridge! : String
      @ng_bridge || raise Api::Denied.new(reason: "unconfigured")
    end

    # *text* as a bindable MAC: lower case `aa:bb:cc:dd:ee:ff`, unicast, not
    # all zero, matching `mac` entirely. Returns the normalised text.
    def mac!(text : String) : String
      mac = text.downcase
      ok = mac.bytesize == 17 && mac.matches?(/\A[0-9a-f]{2}(:[0-9a-f]{2}){5}\z/) &&
           mac[1].to_i(16).even? && mac != "00:00:00:00:00:00" && whole?(@mac, mac)
      raise Api::Invalid.new(reason: "mac") unless ok
      mac
    end

    # *text* as a bindable address: IPv4 inside the bridge's network, not its
    # network, broadcast or own address. Returns the normalised text.
    def address!(text : String) : String
      network = @address.try { |value| Policy.network(value) } || raise Api::Invalid.new(reason: "address")
      value = Policy.ipv4(text) || raise Api::Invalid.new(reason: "address")
      base, prefix, own = network
      mask = ~0_u32 << (32 - prefix)
      broadcast = base | ~mask
      unless (value & mask) == base && value != base && value != broadcast && value != own
        raise Api::Invalid.new(reason: "address")
      end
      "#{value >> 24}.#{(value >> 16) & 255}.#{(value >> 8) & 255}.#{value & 255}"
    end

    # :nodoc:
    def self.ipv4(text : String) : UInt32?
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

    # :nodoc:
    # `"10.77.0.1/24"` as {network, prefix, own address}.
    def self.network(text : String) : {UInt32, Int32, UInt32}?
      address, _, prefix_text = text.partition('/')
      return unless prefix_text.matches?(/\A[0-9]{1,2}\z/)
      prefix = prefix_text.to_i
      return unless 8 <= prefix <= 30
      own = ipv4(address) || return
      {own & (~0_u32 << (32 - prefix)), prefix, own}
    end

    # The description a tap of *owner* carries.
    def description(owner : String) : String
      "#{@description_prefix}#{owner}"
    end

    private def whole?(pattern : Regex, text : String) : Bool
      match = pattern.match(text)
      !match.nil? && match.begin == 0 && match.end == text.size
    end
  end
end
