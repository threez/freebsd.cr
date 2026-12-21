require "../sysctl"
require "./nv_ioctl"

module FreeBSD::Net
  # :nodoc:
  module IOC
    # <net/if_pfsync.h>: _IOW / _IOWR('i', n, struct ifreq)
    SIOCSETPFSYNC   = iow('i', 247, sizeof(LibNet::Ifreq))
    SIOCGETPFSYNC   = iowr('i', 248, sizeof(LibNet::Ifreq))
    SIOCSETPFSYNCNV = iow('i', 249, sizeof(LibNet::Ifreq))
    SIOCGETPFSYNCNV = iowr('i', 250, sizeof(LibNet::Ifreq))
  end

  # pfsync(4): the pf state table synchronisation interface of a
  # redundant firewall pair — the interface, its sync device and peer,
  # `maxupd` and `defer` settings, and the protocol counters.
  #
  # ```
  # pfsync = FreeBSD::Net.create(:pfsync) do
  #   syncdev "em1"
  #   syncpeer "10.0.0.2" # unicast; the default is multicast 224.0.0.240
  #   maxupd 128
  #   defer true
  #   up
  # end
  # pfsync.pfsync.syncdev # => "em1"
  # FreeBSD::Net::PfSync.stats.output_packets
  # ```
  #
  # pfsync needs `pf` (loaded with it), and there is one pfsync interface
  # per vnet (`pfsync0`). Changing it needs root.
  module PfSync
    # `pfsyncr_defer` / `status.flags` bits.
    FLAG_OK    = 0x1
    FLAG_DEFER = 0x2

    # The state message formats the kernel can speak (`version`); older
    # ones synchronise with firewalls on older FreeBSD releases.
    VERSIONS = {1301, 1400, 1500}

    # IPv4 / IPv6 multicast groups pfsync uses without a `syncpeer`.
    DEFAULT_GROUP4 = "224.0.0.240"
    DEFAULT_GROUP6 = "ff12::f0"

    # `pfsync(4)`'s configuration as the kernel reports it
    # (`ifconfig pfsync0`).
    record Config,
      syncdev : String?,
      syncpeer : IPAddress?,
      maxupdates : Int32,
      version : Int32,
      flags : Int32 do
      # `defer` is on: the first packet of a state waits for the peer's ack.
      def defer? : Bool
        @flags & FLAG_DEFER != 0
      end

      # True when the peer is the multicast group (or unset).
      def multicast? : Bool
        case peer = @syncpeer
        when Nil       then true
        when IPAddress then peer.inet6? ? peer.bytes[0] == 0xff_u8 : (224_u8..239_u8).includes?(peer.bytes[0])
        else                false
        end
      end

      # :nodoc:
      def self.from_nvlist(pull : NVList::PullParser) : Config
        peer = pull.read_nvlist?("syncpeer").try do |entry|
          entry.read_binary?("address").try { |bytes| NV.read_sockaddr(bytes).try(&.[0]) }
        end
        new(
          syncdev: pull.read_string?("syncdev"),
          syncpeer: peer,
          maxupdates: (pull.read_number?("maxupdates") || 0_u64).to_i32,
          version: (pull.read_number?("version") || 0_u64).to_i32,
          flags: (pull.read_number?("flags") || 0_u64).to_i32,
        )
      end
    end

    # Changes to the pfsync interface, recorded by the DSL of
    # `Net.create(:pfsync)`, `Interface#update` and
    # `Interface#configure_pfsync`. Anything left out stays as it is.
    class Settings
      getter syncdev : String? = nil
      getter? syncdev_set = false
      getter syncpeer : IPAddress? = nil
      getter? syncpeer_set = false
      getter maxupdates : Int32? = nil
      getter? defer : Bool? = nil
      getter version : Int32? = nil

      # The interface to send and receive states on (`syncdev em1`); nil
      # stops synchronising.
      def syncdev(value : (String | Interface)?) : Nil
        name = value.is_a?(Interface) ? value.name : value
        if name && (name.empty? || name.bytesize >= LibNet::IFNAMSIZ || name.includes?('\0'))
          raise InvalidError.new("pfsync", "invalid sync device #{name.inspect}")
        end
        @syncdev = name
        @syncdev_set = true
      end

      # Where to send states: a unicast address (for example through
      # ipsec(4)'s `enc0`) or a multicast group; nil goes back to the
      # default group (`syncpeer 224.0.0.240` / `ff12::f0`). pfsync is
      # neither authenticated nor encrypted: use a dedicated link or IPsec,
      # not a shared segment (the multicast group accepts anyone's states).
      def syncpeer(value : (String | IPAddress)?) : Nil
        @syncpeer = value.try { |text| PfSync.parse_peer(text) }
        @syncpeer_set = true
      end

      # How often a state may change before its update is sent (0..255,
      # `maxupd`).
      def maxupd(value : Int) : Nil
        raise InvalidError.new("pfsync", "invalid maxupd #{value} (0..255)") unless 0 <= value <= 255
        @maxupdates = value.to_i32
      end

      # Hold the first packet of a new state until the peer acknowledged
      # it (`defer` / `-defer`).
      def defer(value : Bool = true) : Nil
        @defer = value
      end

      # The message format version: 0 (the default, the newest), 1301,
      # 1400 or 1500.
      def pfsync_version(value : Int) : Nil
        raise InvalidError.new("pfsync", "invalid pfsync version #{value} (0, #{VERSIONS.join(", ")})") unless value == 0 || VERSIONS.includes?(value)
        @version = value.to_i32
      end

      def empty? : Bool
        !@syncdev_set && !@syncpeer_set && @maxupdates.nil? && @defer.nil? && @version.nil?
      end

      # :nodoc:
      # The kernel replaces the whole configuration (and ignores a request
      # without `maxupdates`, `flags` and `version`), so the changes go on
      # top of the current settings.
      def to_nvlist(current : Config, builder : NVList::Builder) : Nil
        dev = @syncdev_set ? @syncdev : current.syncdev
        # The kernel keeps its peer when the request has no (or an
        # unspecified) family, so "back to the default group" is sent as
        # 0.0.0.0, which it maps to the group.
        peer = @syncpeer_set ? (@syncpeer || IPAddress.new(AF_INET, Bytes.new(4), 32)) : current.syncpeer
        flags = current.flags
        @defer.try { |enabled| flags = enabled ? (flags | FLAG_DEFER) : (flags & ~FLAG_DEFER) }
        builder.string("syncdev", dev) if dev && !dev.empty?
        builder.number("maxupdates", (@maxupdates || current.maxupdates).to_u64)
        builder.number("flags", flags.to_u64)
        builder.number("version", (@version || current.version).to_u64)
        peer.try do |address|
          builder.nvlist("syncpeer") do |child|
            child.number("af", address.family.to_u64)
            child.binary("address", NV.sockaddr(address.family, address.bytes))
          end
        end
      end
    end

    # :nodoc:
    def self.parse_peer(value : String | IPAddress) : IPAddress
      address = value.is_a?(IPAddress) ? value : IPAddress.parse(value)
      unless address.prefix == address.bytes.size * 8
        raise InvalidError.new("pfsync", "a sync peer is a host address, not #{address}")
      end
      address
    end

    # Per-action counters of `Stats`, in the order of `PFSYNC_ACT_*`.
    ACTIONS = %w[clr ins_1301 ins_ack upd_1301 upd_c upd_req del del_c ins_f del_f bus tdb eof
      ins_1400 upd_1400 ins_1500 upd_1500]

    # `net.pfsync.stats` (struct pfsyncstats): the protocol counters of
    # this vnet.
    record Stats,
      input_packets : UInt64,
      input_packets6 : UInt64,
      bad_interface : UInt64,
      bad_ttl : UInt64,
      short_header : UInt64,
      bad_version : UInt64,
      bad_action : UInt64,
      bad_length : UInt64,
      bad_auth : UInt64,
      stale : UInt64,
      bad_values : UInt64,
      bad_state : UInt64,
      output_packets : UInt64,
      output_packets6 : UInt64,
      no_memory : UInt64,
      output_errors : UInt64,
      received : Array(UInt64),
      sent : Array(UInt64) do
      # Size of struct pfsyncstats: 16 counters and two arrays of
      # `PFSYNC_ACT_MAX` (17).
      SIZE = (16 + 2 * 17) * 8

      # States received with `action` (one of `ACTIONS`, such as
      # `"upd_c"`).
      def received(action : String) : UInt64
        @received[PfSync.action_index(action)]
      end

      # Messages sent with `action`.
      def sent(action : String) : UInt64
        @sent[PfSync.action_index(action)]
      end

      # :nodoc:
      def self.parse(bytes : Bytes) : Stats
        unless bytes.size >= SIZE
          raise SystemError.new("net.pfsync.stats", "net.pfsync.stats: #{bytes.size} bytes, expected #{SIZE}")
        end
        values = Array(UInt64).new(SIZE // 8) do |i|
          IO::ByteFormat::SystemEndian.decode(UInt64, bytes[i * 8, 8])
        end
        new(*{
          values[0], values[1], values[2], values[3], values[4], values[5], values[6], values[7],
          values[8], values[9], values[10], values[11], values[12], values[13], values[14], values[15],
          values[16, 17], values[33, 17],
        })
      end
    end

    # :nodoc:
    def self.action_index(action : String) : Int32
      ACTIONS.index(action) || raise InvalidError.new("pfsync", "unknown pfsync action #{action.inspect} (#{ACTIONS.join(", ")})")
    end

    # The protocol counters of this vnet (`sysctl net.pfsync.stats`).
    # Raises `NotFoundError` when pfsync is not loaded. Unprivileged.
    def self.stats : Stats
      Stats.parse(Sysctl.get_bytes("net.pfsync.stats"))
    rescue ex : Sysctl::NotFoundError
      raise NotFoundError.new("net.pfsync.stats", "pfsync is not loaded (kldload pfsync)", ex.errno)
    end

    # Loads pf and pfsync unless they are available (root); `create` does
    # it too. Returns true when something was loaded.
    def self.ensure_loaded : Bool
      Kld.ensure_loaded("pfsync")
    end

    # :nodoc:
    # SIOCGETPFSYNCNV / SIOCSETPFSYNCNV on `name`. The kernel answers EFBIG
    # (without saying how much) when the buffer is too small.
    def self.ioctl_get(name : String) : Bytes
      size = 1024
      loop do
        buffer = Bytes.new(size)
        request = LibNet::IfreqNv.new
        Net.copy_name(request.name.to_unsafe, name)
        request.buf_length = size.to_u32
        request.buffer = buffer.to_unsafe.as(Void*)
        begin
          Net.ioctl("SIOCGETPFSYNCNV", IOC::SIOCGETPFSYNCNV, pointerof(request), name)
          return buffer[0, request.length.to_i].dup
        rescue ex : SystemError
          raise ex unless ex.errno == Errno::EFBIG && size < 1024 * 1024
          size *= 2
        end
      end
    end

    # :nodoc:
    def self.ioctl_set(name : String, data : Bytes) : Nil
      request = LibNet::IfreqNv.new
      Net.copy_name(request.name.to_unsafe, name)
      request.buf_length = data.size.to_u32
      request.length = data.size.to_u32
      request.buffer = data.to_unsafe.as(Void*)
      Net.ioctl("SIOCSETPFSYNCNV", IOC::SIOCSETPFSYNCNV, pointerof(request), name)
    end
  end

  class Interface
    # True for a pfsync(4) interface.
    def pfsync? : Bool
      kind == "pfsync"
    end

    # The settings of this pfsync(4) interface, as `ifconfig pfsync0`
    # shows them. Raises `InvalidError` for other interfaces.
    def pfsync : PfSync::Config
      {% if flag?(:freebsd) %}
        raise InvalidError.new("SIOCGETPFSYNCNV", "#{@name} is not a pfsync interface") unless pfsync?
        reply = PfSync.ioctl_get(@name)
        NV.unpack("SIOCGETPFSYNCNV", reply) { |pull| PfSync::Config.from_nvlist(pull) }
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Changes the pfsync settings recorded by the block (see
    # `PfSync::Settings`). Needs root.
    #
    # ```
    # pfsync.configure_pfsync do
    #   syncdev "em1"
    #   maxupd 64
    #   defer false
    # end
    # ```
    def configure_pfsync(&) : self
      settings = PfSync::Settings.new
      with settings yield settings
      configure_pfsync(settings)
    end

    def configure_pfsync(settings : PfSync::Settings) : self
      {% if flag?(:freebsd) %}
        return self if settings.empty?
        current = pfsync
        builder = NVList::Builder.new
        begin
          settings.to_nvlist(current, builder)
          NV.pack("SIOCSETPFSYNCNV", builder) { |bytes| PfSync.ioctl_set(@name, bytes) }
        ensure
          builder.close
        end
        self
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end
  end
end
