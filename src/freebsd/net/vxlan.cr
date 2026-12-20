require "../sysctl"

lib LibNet
  # struct ifvxlancmd (<net/if_vxlan.h>); `sa` is a union vxlan_sockaddr
  # (sockaddr_in6 sized, 4-byte aligned).
  struct VxlanCmd
    flags : UInt32
    vni : UInt32
    ftable_timeout : UInt32
    ftable_max : UInt32
    port : UInt16
    port_min : UInt16
    port_max : UInt16
    mac : UInt8[6]
    ttl : UInt8
    pad : UInt8[3]
    sa : UInt8[28]
    ifname : UInt8[16]
  end

  # struct ifvxlancfg
  struct VxlanCfg
    vni : UInt32
    local_sa : UInt8[28]
    remote_sa : UInt8[28]
    mc_ifindex : UInt32
    ftable_cnt : UInt32
    ftable_max : UInt32
    ftable_timeout : UInt32
    port_min : UInt16
    port_max : UInt16
    learn : UInt8
    ttl : UInt8
    pad : UInt8[2]
  end
end

module FreeBSD::Net
  # :nodoc:
  module IOC
    VXLAN_CMD_GET_CONFIG         =  0
    VXLAN_CMD_SET_VNI            =  1
    VXLAN_CMD_SET_LOCAL_ADDR     =  2
    VXLAN_CMD_SET_REMOTE_ADDR    =  4
    VXLAN_CMD_SET_LOCAL_PORT     =  5
    VXLAN_CMD_SET_REMOTE_PORT    =  6
    VXLAN_CMD_SET_PORT_RANGE     =  7
    VXLAN_CMD_SET_FTABLE_TIMEOUT =  8
    VXLAN_CMD_SET_FTABLE_MAX     =  9
    VXLAN_CMD_SET_MULTICAST_IF   = 10
    VXLAN_CMD_SET_TTL            = 11
    VXLAN_CMD_SET_LEARN          = 12
    VXLAN_CMD_FTABLE_ENTRY_ADD   = 13
    VXLAN_CMD_FTABLE_ENTRY_REM   = 14
    VXLAN_CMD_FLUSH              = 15
  end

  # VXLAN tunnel endpoints (vxlan(4)): a virtual Ethernet segment carried
  # over UDP between hosts, for jails and VMs on different machines. Each
  # segment has a 24-bit VNI; the endpoint is unicast (one `remote`) or
  # multicast (a `group` on a `dev`).
  #
  # ```
  # vx = FreeBSD::Net.create(:vxlan) do
  #   vxlan_id 108
  #   vxlan_local "192.0.2.1"
  #   vxlan_remote "192.0.2.2"
  #   up
  # end
  # vx.vxlan.vni # => 108
  # ```
  module Vxlan
    VNI_MAX            = 1 << 24
    PORT               = 4789 # IANA
    LEGACY_PORT        = 8472 # Linux
    FTABLE_MAX         = 2000
    FTABLE_MAX_TIMEOUT = 60 * 60 * 24

    # The segment's settings as the kernel holds them.
    struct Config
      getter vni : UInt32?
      getter local : IPAddress?
      getter remote : IPAddress?
      getter local_port : UInt16
      getter remote_port : UInt16
      getter device : String?
      getter ttl : UInt8
      getter? learn : Bool
      getter entry_count : UInt32
      getter max_entries : UInt32
      getter timeout : UInt32
      getter port_min : UInt16
      getter port_max : UInt16

      def initialize(@vni, @local, @remote, @local_port, @remote_port, @device, @ttl, @learn,
                     @entry_count, @max_entries, @timeout, @port_min, @port_max)
      end

      # True when `remote` is a multicast group address.
      def multicast? : Bool
        remote.try { |address| Vxlan.multicast?(address) } || false
      end
    end

    # A forwarding table entry: where frames for `mac` are sent.
    struct Entry
      getter mac : MACAddress
      getter address : IPAddress
      getter? static : Bool
      getter expires : Int64

      def initialize(@mac, @address, @static, @expires)
      end

      # Parses the text of `net.link.vxlan.N.ftable.dump`: one entry per
      # line, `S 0x01 02:00:00:00:00:01 192.0.2.7 00000000` (`D` is a
      # learned entry, `S` a static one).
      def self.parse_dump(text : String) : Array(Entry)
        entries = [] of Entry
        text.each_line do |line|
          fields = line.split
          next unless fields.size == 5 && fields[0].in?("S", "D")
          entries << new(MACAddress.parse(fields[2]), IPAddress.parse(fields[3]), fields[0] == "S", fields[4].to_i64? || 0_i64)
        end
        entries
      end
    end

    # The changes recorded by the `vxlan_*` directives of a `Net::Spec`
    # (applied in this order: id, addresses, ports, device, ttl, learning,
    # table limits, static entries).
    class Settings
      getter vni : UInt32? = nil
      getter local : IPAddress? = nil
      getter remote : IPAddress? = nil
      getter local_port : UInt16? = nil
      getter remote_port : UInt16? = nil
      getter port_range : {UInt16, UInt16}? = nil
      getter device : String? = nil
      getter ttl : UInt8? = nil
      getter learn : Bool? = nil
      getter timeout : UInt32? = nil
      getter max_entries : UInt32? = nil
      getter entries = [] of {MACAddress, IPAddress}
      getter removed_entries = [] of MACAddress
      getter? flush : Bool = false

      def empty? : Bool
        [@vni, @local, @remote, @local_port, @remote_port, @port_range, @device, @ttl, @learn, @timeout, @max_entries].all?(Nil) &&
          @entries.empty? && @removed_entries.empty? && !@flush
      end

      def vni(value : Int) : Nil
        raise InvalidError.new("vxlan", "VNI must be 0..#{VNI_MAX - 1}, not #{value}") unless 0 <= value < VNI_MAX
        @vni = value.to_u32
      end

      def local(value : String | IPAddress) : Nil
        address = Vxlan.address(value, "local")
        raise InvalidError.new("vxlan", "the local address cannot be a multicast group") if Vxlan.multicast?(address)
        @local = address
      end

      def remote(value : String | IPAddress) : Nil
        @remote = Vxlan.address(value, "remote")
      end

      # A multicast group (the remote of a multicast endpoint).
      def group(value : String | IPAddress) : Nil
        address = Vxlan.address(value, "group")
        raise InvalidError.new("vxlan", "#{address.ip} is not a multicast address") unless Vxlan.multicast?(address)
        @remote = address
      end

      def device(value : String | Interface) : Nil
        name = value.to_s
        Net.copy_name(Bytes.new(LibNet::IFNAMSIZ).to_unsafe, name)
        @device = name
      end

      def local_port(value : Int) : Nil
        @local_port = Vxlan.port(value, "local port")
      end

      def remote_port(value : Int) : Nil
        @remote_port = Vxlan.port(value, "remote port")
      end

      def port_range(min : Int, max : Int) : Nil
        low, high = Vxlan.port(min, "port range"), Vxlan.port(max, "port range")
        raise InvalidError.new("vxlan", "port range #{min}..#{max} is backwards") if high < low
        @port_range = {low, high}
      end

      def ttl(value : Int) : Nil
        raise InvalidError.new("vxlan", "TTL must be 0..255, not #{value}") unless 0 <= value <= 255
        @ttl = value.to_u8
      end

      def learn(value : Bool) : Nil
        @learn = value
      end

      def timeout(seconds : Int) : Nil
        raise InvalidError.new("vxlan", "table timeout must be 0..#{FTABLE_MAX_TIMEOUT} seconds") unless 0 <= seconds <= FTABLE_MAX_TIMEOUT
        @timeout = seconds.to_u32
      end

      def max_entries(value : Int) : Nil
        raise InvalidError.new("vxlan", "table size must be 0..#{FTABLE_MAX}") unless 0 <= value <= FTABLE_MAX
        @max_entries = value.to_u32
      end

      def entry(mac : String | MACAddress, address : String | IPAddress) : Nil
        @entries << {Vxlan.mac(mac), Vxlan.address(address, "entry")}
      end

      def remove_entry(mac : String | MACAddress) : Nil
        @removed_entries << Vxlan.mac(mac)
      end

      def flush(value : Bool = true) : Nil
        @flush = value
      end
    end

    # :nodoc:
    def self.mac(value : String | MACAddress) : MACAddress
      value.is_a?(MACAddress) ? value : MACAddress.parse(value)
    end

    # :nodoc:
    def self.address(value : String | IPAddress, what : String) : IPAddress
      address = IPAddress.parse(value)
      bits = address.family == AF_INET6 ? 128 : 32
      raise InvalidError.new("vxlan", "the #{what} address must be a host address, not #{address}") unless address.prefix == bits
      address
    end

    # :nodoc:
    def self.port(value : Int, what : String) : UInt16
      raise InvalidError.new("vxlan", "#{what} must be 1..65535, not #{value}") unless 0 < value < 65536
      value.to_u16
    end

    def self.multicast?(address : IPAddress) : Bool
      first = address.bytes[0]
      address.family == AF_INET6 ? first == 0xff_u8 : (first & 0xf0_u8) == 0xe0_u8
    end

    # :nodoc:
    # A `struct sockaddr_in` / `sockaddr_in6` (with sa_len and the family)
    # in the 28 bytes of a `union vxlan_sockaddr`.
    def self.sockaddr(address : IPAddress) : StaticArray(UInt8, 28)
      sa = StaticArray(UInt8, 28).new(0_u8)
      if address.family == AF_INET6
        sa[0], sa[1] = 28_u8, AF_INET6.to_u8
        address.bytes.each_with_index { |byte, index| sa[8 + index] = byte }
      else
        sa[0], sa[1] = 16_u8, AF_INET.to_u8
        address.bytes.each_with_index { |byte, index| sa[4 + index] = byte }
      end
      sa
    end

    # :nodoc:
    # The address of a vxlan_sockaddr; nil when unset or unspecified.
    def self.address_from(sa : StaticArray(UInt8, 28)) : IPAddress?
      case sa[1].to_i
      when AF_INET
        bytes = Bytes.new(4) { |index| sa[4 + index] }
        IPAddress.new(AF_INET, bytes, 32) unless bytes.all?(&.zero?)
      when AF_INET6
        bytes = Bytes.new(16) { |index| sa[8 + index] }
        IPAddress.new(AF_INET6, bytes, 128) unless bytes.all?(&.zero?)
      end
    end

    # :nodoc:
    # The port of a vxlan_sockaddr (network byte order at offset 2).
    def self.port_from(sa : StaticArray(UInt8, 28)) : UInt16
      (sa[2].to_u16 << 8) | sa[3].to_u16
    end

    # :nodoc:
    def self.mac_bytes(mac : MACAddress) : StaticArray(UInt8, 6)
      StaticArray(UInt8, 6).new { |index| mac.bytes[index] }
    end

    # :nodoc:
    def self.name_bytes(name : String) : StaticArray(UInt8, 16)
      buffer = Bytes.new(LibNet::IFNAMSIZ)
      Net.copy_name(buffer.to_unsafe, name)
      StaticArray(UInt8, 16).new { |index| buffer[index] }
    end
  end

  class Interface
    # The VXLAN settings of this vxlan(4) interface (`ifconfig vxlan0`).
    # Raises `InvalidError` for other interfaces.
    def vxlan : Vxlan::Config
      {% if flag?(:freebsd) %}
        cfg = LibNet::VxlanCfg.new
        begin
          bridge_ioctl(IOC::SIOCGDRVSPEC, IOC::VXLAN_CMD_GET_CONFIG, pointerof(cfg), sizeof(LibNet::VxlanCfg))
        rescue ex : Error
          # Other drivers refuse the command (EINVAL, ENOTTY, EOPNOTSUPP).
          if ex.errno.in?(Errno::EINVAL, Errno::ENOTTY, Errno::EOPNOTSUPP)
            raise InvalidError.new("SIOCGDRVSPEC", "#{@name} is not a vxlan interface", ex.errno)
          end
          raise ex
        end
        local_sa = cfg.local_sa
        remote_sa = cfg.remote_sa
        device = cfg.mc_ifindex.zero? ? nil : Net.interfaces.find { |iface| iface.index == cfg.mc_ifindex }.try(&.name)
        Vxlan::Config.new(
          vni: cfg.vni < Vxlan::VNI_MAX ? cfg.vni : nil,
          local: Vxlan.address_from(local_sa), remote: Vxlan.address_from(remote_sa),
          local_port: Vxlan.port_from(local_sa), remote_port: Vxlan.port_from(remote_sa),
          device: device, ttl: cfg.ttl, learn: cfg.learn != 0,
          entry_count: cfg.ftable_cnt, max_entries: cfg.ftable_max, timeout: cfg.ftable_timeout,
          port_min: cfg.port_min, port_max: cfg.port_max)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # True for a vxlan(4) interface.
    def vxlan? : Bool
      vxlan
      true
    rescue InvalidError
      false
    end

    # Applies the settings recorded by a `Net::Spec`'s `vxlan_*`
    # directives; `update { vxlan_remote "192.0.2.3"; vxlan_ttl 8 }` does
    # the same.
    #
    # The kernel refuses to change the id, addresses, ports and device
    # while the interface is up (`BusyError`); bring it `down` first.
    def configure_vxlan(settings : Vxlan::Settings) : self
      settings.vni.try { |vni| vxlan_command(IOC::VXLAN_CMD_SET_VNI) { |cmd| cmd.vni = vni; cmd } }
      settings.local.try { |address| vxlan_command(IOC::VXLAN_CMD_SET_LOCAL_ADDR) { |cmd| cmd.sa = Vxlan.sockaddr(address); cmd } }
      settings.remote.try { |address| vxlan_command(IOC::VXLAN_CMD_SET_REMOTE_ADDR) { |cmd| cmd.sa = Vxlan.sockaddr(address); cmd } }
      settings.local_port.try { |port| vxlan_command(IOC::VXLAN_CMD_SET_LOCAL_PORT) { |cmd| cmd.port = port; cmd } }
      settings.remote_port.try { |port| vxlan_command(IOC::VXLAN_CMD_SET_REMOTE_PORT) { |cmd| cmd.port = port; cmd } }
      settings.port_range.try do |range|
        vxlan_command(IOC::VXLAN_CMD_SET_PORT_RANGE) { |cmd| cmd.port_min = range[0]; cmd.port_max = range[1]; cmd }
      end
      settings.device.try { |device| vxlan_command(IOC::VXLAN_CMD_SET_MULTICAST_IF) { |cmd| cmd.ifname = Vxlan.name_bytes(device); cmd } }
      settings.ttl.try { |ttl| vxlan_command(IOC::VXLAN_CMD_SET_TTL) { |cmd| cmd.ttl = ttl; cmd } }
      settings.learn.try { |learn| vxlan_command(IOC::VXLAN_CMD_SET_LEARN) { |cmd| cmd.flags = learn ? 2_u32 : 0_u32; cmd } }
      settings.timeout.try { |seconds| vxlan_command(IOC::VXLAN_CMD_SET_FTABLE_TIMEOUT) { |cmd| cmd.ftable_timeout = seconds; cmd } }
      settings.max_entries.try { |count| vxlan_command(IOC::VXLAN_CMD_SET_FTABLE_MAX) { |cmd| cmd.ftable_max = count; cmd } }
      vxlan_flush(all: true) if settings.flush?
      settings.removed_entries.each { |mac| vxlan_remove_entry(mac) }
      settings.entries.each { |(mac, address)| vxlan_add_entry(mac, address) }
      self
    end

    # Adds a static forwarding entry: frames for `mac` go to `address`.
    # The interface needs its remote set first, and `address` must be of
    # the same family.
    def vxlan_add_entry(mac : String | MACAddress, address : String | IPAddress) : self
      mac = Vxlan.mac(mac)
      address = Vxlan.address(address, "entry")
      vxlan_command(IOC::VXLAN_CMD_FTABLE_ENTRY_ADD) do |cmd|
        cmd.mac = Vxlan.mac_bytes(mac)
        cmd.sa = Vxlan.sockaddr(address)
        cmd
      end
      self
    end

    def vxlan_remove_entry(mac : String | MACAddress) : self
      mac = Vxlan.mac(mac)
      vxlan_command(IOC::VXLAN_CMD_FTABLE_ENTRY_REM) { |cmd| cmd.mac = Vxlan.mac_bytes(mac); cmd }
      self
    end

    # Drops learned entries, and static ones too with `all: true`.
    def vxlan_flush(all : Bool = false) : self
      vxlan_command(IOC::VXLAN_CMD_FLUSH) { |cmd| cmd.flags = all ? 1_u32 : 0_u32; cmd }
      self
    end

    # The forwarding table (learned and static entries), read from
    # `net.link.vxlan.N.ftable.dump`. The kernel prints at most one page
    # (about 60 entries).
    def vxlan_entries : Array(Vxlan::Entry)
      unit = @original_name[/\Avxlan(\d+)\z/, 1]? || raise InvalidError.new("vxlan", "#{@name} is not a vxlan interface")
      Vxlan::Entry.parse_dump(Sysctl.get_string("net.link.vxlan.#{unit}.ftable.dump"))
    end

    private def vxlan_command(command : Int, & : LibNet::VxlanCmd -> LibNet::VxlanCmd) : Nil
      cmd = yield LibNet::VxlanCmd.new
      bridge_ioctl(IOC::SIOCSDRVSPEC, command, pointerof(cmd), sizeof(LibNet::VxlanCmd))
    end
  end
end
