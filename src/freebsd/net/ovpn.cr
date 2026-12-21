require "socket"
require "./nv_ioctl"

module FreeBSD::Net
  # OpenVPN DCO (ovpn(4), if_ovpn): the OpenVPN data channel in the kernel.
  # OpenVPN's userland keeps the control channel (TLS, authentication) and
  # hands the kernel what it negotiated: the UDP socket, the peers and
  # their keys. This module speaks that kernel interface, the one
  # `openvpn --enable-dco` uses (nvlist requests over `SIOCSDRVSPEC` /
  # `SIOCGDRVSPEC`, see `<net/if_ovpn.h>`), so a program can be the control
  # plane itself, or inspect and manage an interface OpenVPN created.
  #
  # ```
  # socket = UDPSocket.new
  # socket.bind("0.0.0.0", 1194)
  #
  # ovpn = FreeBSD::Net.create(:ovpn) { address "10.8.0.1/24" }
  # dco = ovpn.ovpn
  # dco.new_peer(1, socket, remote: "198.51.100.7:1194", vpn_ipv4: "10.8.0.2")
  # dco.new_key(1, key_id: 0, cipher: :aes_256_gcm,
  #   encrypt: Ovpn::KeyDirection.new(tx_key, tx_iv),
  #   decrypt: Ovpn::KeyDirection.new(rx_key, rx_iv))
  # dco.keepalive(1, interval: 10, timeout: 60)
  # dco.start
  # dco.peer_stats                        # => [#<PeerStats peer_id=1 ...>]
  # dco.each_notification { |event| ... } # peers that timed out, floated, ...
  # ```
  #
  # All requests need root (`PRIV_NET_OVPN`). `if_ovpn` is loaded on
  # demand.
  module Ovpn
    # Largest request the kernel accepts (`OVPN_MAX_REQUEST_SIZE`).
    MAX_REQUEST_SIZE = 4096

    # Interface flags `Device#ifmode` sets (`<net/if.h>`).
    IFF_BROADCAST   =    0x2
    IFF_POINTOPOINT =   0x10
    IFF_MULTICAST   = 0x8000

    # Size of a key direction's nonce tail.
    KEY_IV_SIZE = 8

    # The driver commands, `_IO('D', n)` of `<net/if_ovpn.h>`.
    enum Command : UInt64
      NewPeer      = 0x20004401
      DelPeer      = 0x20004402
      GetStats     = 0x20004403
      NewKey       = 0x20004404
      SwapKeys     = 0x20004405
      DelKey       = 0x20004406
      SetPeer      = 0x20004407
      StartVpn     = 0x20004408
      PollPkt      = 0x2000440a
      GetPkt       = 0x2000440b
      SetIfmode    = 0x2000440c
      GetPeerStats = 0x2000440d
    end

    enum NotificationType
      # The peer is gone (see `DelReason`).
      DelPeer = 0
      # The primary key is running out: negotiate a new one.
      RotateKey = 1
      # The peer's address changed (a client roamed).
      Float = 2
    end

    enum DelReason
      Requested = 0
      # The keepalive timeout expired.
      Timeout = 1
    end

    # A peer holds a primary and a secondary key; `Device#swap_keys` switches
    # them when a rekey has completed.
    enum KeySlot
      Primary   = 0
      Secondary = 1
    end

    # The data channel ciphers OpenVPN DCO supports, by OpenVPN's names.
    enum Cipher
      None
      Aes128Gcm
      Aes192Gcm
      Aes256Gcm
      Chacha20Poly1305

      # The name the kernel expects (`"AES-256-GCM"`, `"none"`, …).
      def wire_name : String
        case self
        in None             then "none"
        in Aes128Gcm        then "AES-128-GCM"
        in Aes192Gcm        then "AES-192-GCM"
        in Aes256Gcm        then "AES-256-GCM"
        in Chacha20Poly1305 then "CHACHA20-POLY1305"
        end
      end

      def key_size : Int32
        case self
        in None             then 0
        in Aes128Gcm        then 16
        in Aes192Gcm        then 24
        in Aes256Gcm        then 32
        in Chacha20Poly1305 then 32
        end
      end

      # `"AES-256-GCM"`, `"aes_256_gcm"`, `"chacha20-poly1305"`, `"none"`, …
      def self.lookup(value : String | Cipher | Symbol) : Cipher
        return value if value.is_a?(Cipher)
        normalized = value.to_s.downcase.gsub('_', '-')
        values.find { |cipher| cipher.wire_name.downcase == normalized } ||
          raise InvalidError.new("ovpn", "unsupported cipher #{value.inspect} (none, AES-128/192/256-GCM, CHACHA20-POLY1305)")
      end
    end

    # One direction of a data channel key: the cipher key and the 8 byte
    # nonce tail (OpenVPN's "implicit IV"). `inspect` hides the key.
    struct KeyDirection
      getter key : Bytes
      getter nonce_tail : Bytes

      def initialize(key : Bytes, nonce_tail : Bytes)
        @key = key.dup
        @nonce_tail = nonce_tail.dup
      end

      # For `Cipher::None`, which has no key material.
      def self.none : KeyDirection
        new(Bytes.empty, Bytes.empty)
      end

      def inspect(io : IO) : Nil
        io << "#<FreeBSD::Net::Ovpn::KeyDirection (secret)>"
      end

      # Zeroes the key material (`explicit_bzero`). The struct holds its own
      # copy of what you passed to `new`: wipe your source buffers too.
      def wipe : Nil
        WireGuard.wipe(@key)
        WireGuard.wipe(@nonce_tail)
      end
    end

    # A packet or byte count in each direction.
    record Counters, input : UInt64, output : UInt64

    # The interface's counters (`OVPN_GET_STATS`). The kernel reports the
    # `tunnel` and `transport` byte counts of both directions from the
    # received counter (a bug in if_ovpn.c), so their `out` equals `in`.
    record Stats,
      lost_control : Counters,
      lost_data : Counters,
      no_memory_data : Counters,
      data : Counters,
      control : Counters,
      tunnel_bytes : Counters,
      transport_bytes : Counters do
      # :nodoc:
      def self.from_nvlist(pull : NVList::PullParser) : Stats
        new(
          Ovpn.counters(pull, "lost_ctrl"), Ovpn.counters(pull, "lost_data"), Ovpn.counters(pull, "nomem_data"),
          Ovpn.counters(pull, "data"), Ovpn.counters(pull, "ctrl"), Ovpn.counters(pull, "tunnel"),
          Ovpn.counters(pull, "transport"))
      end
    end

    # A peer's counters (`OVPN_GET_PEER_STATS`).
    record PeerStats, peer_id : UInt32, packets : Counters, bytes : Counters

    # A message from the kernel (`OVPN_GET_PKT`).
    record Notification,
      peer_id : UInt32,
      type : NotificationType,
      reason : DelReason?,
      packets : Counters?,
      bytes : Counters?,
      address : Socket::IPAddress? do
      # :nodoc:
      def self.from_nvlist(pull : NVList::PullParser) : Notification
        type = NotificationType.from_value?((pull.read_number?("notification") || 0_u64).to_i32) || NotificationType::DelPeer
        new(
          peer_id: (pull.read_number?("peerid") || 0_u64).to_u32,
          type: type,
          reason: pull.read_number?("del_reason").try { |value| DelReason.from_value?(value.to_i32) },
          packets: pull.read_nvlist?("packets").try { |child| Ovpn.counters_of(child) },
          bytes: pull.read_nvlist?("bytes").try { |child| Ovpn.counters_of(child) },
          address: pull.read_nvlist?("address").try { |child| Ovpn.address_from(child) },
        )
      end
    end

    # :nodoc:
    def self.counters(pull : NVList::PullParser, key : String) : Counters
      pull.read_nvlist?(key).try { |child| counters_of(child) } || Counters.new(0_u64, 0_u64)
    end

    # :nodoc:
    def self.counters_of(child : NVList::PullParser) : Counters
      Counters.new(child.read_number?("in") || 0_u64, child.read_number?("out") || 0_u64)
    end

    # :nodoc:
    # An endpoint as a `Socket::IPAddress` (a `host:port` string is
    # resolved, as for WireGuard).
    def self.endpoint(value : Socket::IPAddress | String, port_zero : Bool = false) : Socket::IPAddress
      if port_zero && value.is_a?(String) && value.ends_with?(":0")
        # A local address may leave the port to the socket's.
        return Socket::IPAddress.new(WireGuard.parse_endpoint(value.rchop('0') + "1").address, 0)
      end
      WireGuard.parse_endpoint(value)
    rescue ex : InvalidError
      raise InvalidError.new("ovpn", ex.message.to_s)
    end

    # :nodoc:
    # Splits an endpoint into family, address bytes, port and scope.
    def self.endpoint_parts(address : Socket::IPAddress) : {Int32, Bytes, UInt16, UInt32}
      bytes = WireGuard.sockaddr(address)
      if bytes[1].to_i == AF_INET6
        scope = IO::ByteFormat::SystemEndian.decode(UInt32, bytes[24, 4])
        {AF_INET6, bytes[8, 16].dup, address.port.to_u16, scope}
      else
        {AF_INET, bytes[4, 4].dup, address.port.to_u16, 0_u32}
      end
    end

    # :nodoc:
    # The nvlist form of an address (`ovpn_nvlist_to_sockaddr`): the port
    # goes in network byte order because the kernel stores it unchanged.
    def self.add_sockaddr(builder : NVList::Builder, key : String, address : Socket::IPAddress) : Nil
      family, bytes, port, scope = endpoint_parts(address)
      builder.nvlist(key) do |child|
        child.number("af", family.to_u64)
        child.number("port", NV.network_order(port).to_u64)
        child.binary("address", bytes)
        child.number("scopeid", scope.to_u64) if family == AF_INET6 && scope != 0
      end
    end

    # :nodoc:
    def self.address_from(pull : NVList::PullParser) : Socket::IPAddress?
      bytes = pull.read_binary?("address") || return
      port = NV.host_order((pull.read_number?("port") || 0_u64).to_u16)
      family = (pull.read_number?("af") || 0_u64).to_i32
      case family
      when AF_INET  then NV.read_sockaddr(NV.sockaddr(AF_INET, bytes)).try { |(ip, _)| Socket::IPAddress.new(ip.ip, port.to_i) }
      when AF_INET6 then NV.read_sockaddr(NV.sockaddr(AF_INET6, bytes)).try { |(ip, _)| Socket::IPAddress.new(ip.ip, port.to_i) }
      end
    rescue InvalidError
      nil
    end

    # :nodoc:
    # A peer's address inside the VPN as raw bytes (`vpn_ipv4`: 4 bytes,
    # `vpn_ipv6`: 16).
    def self.vpn_address(value : String | IPAddress | Socket::IPAddress, family : Int32) : Bytes
      address = case value
                in IPAddress         then value
                in String            then IPAddress.parse(value)
                in Socket::IPAddress then IPAddress.parse(value.address)
                end
      raise InvalidError.new("ovpn", "#{address} is not an IPv#{family == AF_INET ? 4 : 6} address") unless address.family == family
      address.bytes.dup
    end

    # :nodoc:
    def self.check_peer_id(id : Int) : UInt64
      raise InvalidError.new("ovpn", "invalid peer id #{id} (0..#{UInt32::MAX})") unless 0 <= id <= UInt32::MAX
      id.to_u64
    end

    # :nodoc:
    # The `OVPN_NEW_PEER` request.
    def self.peer_nvlist(builder : NVList::Builder, peer_id : Int, fd : Int, remote : Socket::IPAddress | String,
                         local : (Socket::IPAddress | String)? = nil,
                         vpn_ipv4 : (String | IPAddress | Socket::IPAddress)? = nil,
                         vpn_ipv6 : (String | IPAddress | Socket::IPAddress)? = nil) : Nil
      raise InvalidError.new("ovpn", "invalid socket #{fd}") unless fd >= 0
      remote_address = endpoint(remote)
      local_address = local.try { |value| endpoint(value, port_zero: true) }
      if local_address && local_address.family != remote_address.family
        raise InvalidError.new("ovpn", "local and remote addresses differ in family")
      end
      builder.number("peerid", check_peer_id(peer_id))
      builder.number("fd", fd.to_u64)
      add_sockaddr(builder, "remote", remote_address)
      local_address.try { |address| add_sockaddr(builder, "local", address) }
      vpn_ipv4.try { |value| builder.binary("vpn_ipv4", vpn_address(value, AF_INET)) }
      vpn_ipv6.try { |value| builder.binary("vpn_ipv6", vpn_address(value, AF_INET6)) }
    end

    # :nodoc:
    # The `OVPN_NEW_KEY` request.
    def self.key_nvlist(builder : NVList::Builder, peer_id : Int, slot : KeySlot, key_id : Int, cipher : Cipher,
                        encrypt : KeyDirection, decrypt : KeyDirection) : Nil
      raise InvalidError.new("ovpn", "invalid key id #{key_id} (0..255)") unless 0 <= key_id <= 255
      [{"encrypt", encrypt}, {"decrypt", decrypt}].each do |(label, direction)|
        next if cipher.none?
        unless direction.key.size == cipher.key_size
          raise InvalidError.new("ovpn", "the #{label} key of #{cipher.wire_name} has #{cipher.key_size} bytes, not #{direction.key.size}")
        end
        unless direction.nonce_tail.size == KEY_IV_SIZE
          raise InvalidError.new("ovpn", "the #{label} nonce tail has #{KEY_IV_SIZE} bytes, not #{direction.nonce_tail.size}")
        end
      end
      builder.number("slot", slot.value.to_u64)
      builder.number("keyid", key_id.to_u64)
      builder.number("peerid", check_peer_id(peer_id))
      builder.nvlist("encrypt") { |child| direction_nvlist(child, cipher, encrypt) }
      builder.nvlist("decrypt") { |child| direction_nvlist(child, cipher, decrypt) }
    end

    private def self.direction_nvlist(builder : NVList::Builder, cipher : Cipher, direction : KeyDirection) : Nil
      builder.string("cipher", cipher.wire_name)
      return if cipher.none?
      # libnv copies the binaries; its copy is zeroed by `NV.wipe` after the call.
      builder.binary("key", direction.key)
      builder.binary("iv", direction.nonce_tail)
    end

    # The OpenVPN DCO control surface of one `ovpn` interface; get it with
    # `Interface#ovpn`.
    class Device
      getter name : String

      def initialize(@name : String)
      end

      # Adds a peer: its id (OpenVPN's peer-id), the connected or bound
      # UDP socket OpenVPN uses for it (a `UDPSocket` or a file descriptor;
      # every peer of an interface shares one) and the peer's address. The
      # kernel takes the socket over, so keep it open. `local` is needed
      # only for multihomed servers, `vpn_ipv4` / `vpn_ipv6` are the peer's
      # addresses inside the tunnel (the kernel routes by them).
      #
      # Raises `ExistsError` for a used peer id, `BusyError` when the
      # interface already has peers on another socket.
      def new_peer(peer_id : Int, socket : ::Socket | Int, remote : Socket::IPAddress | String,
                   local : (Socket::IPAddress | String)? = nil,
                   vpn_ipv4 : (String | IPAddress | Socket::IPAddress)? = nil,
                   vpn_ipv6 : (String | IPAddress | Socket::IPAddress)? = nil) : self
        fd = socket.is_a?(::Socket) ? socket.fd : socket
        set("OVPN_NEW_PEER", Command::NewPeer) do |builder|
          Ovpn.peer_nvlist(builder, peer_id, fd, remote, local, vpn_ipv4, vpn_ipv6)
        end
        self
      end

      # Removes a peer (`NotFoundError` if there is none).
      def del_peer(peer_id : Int) : self
        set("OVPN_DEL_PEER", Command::DelPeer) { |builder| builder.number("peerid", Ovpn.check_peer_id(peer_id)) }
        self
      end

      # Installs the data channel keys of a peer in a slot. `cipher` is a
      # `Cipher`, a symbol (`:aes_256_gcm`) or OpenVPN's name
      # (`"AES-256-GCM"`); the key sizes are checked first. The key
      # material in the arguments is yours to `KeyDirection#wipe`.
      #
      # The cipher `none` (no encryption, no authentication: the kernel
      # forwards user data in the clear) is refused with `InvalidError`
      # unless you pass `allow_none: true`, so a cipher name from a config
      # file or a peer cannot silently switch the tunnel to plaintext.
      def new_key(peer_id : Int, key_id : Int, cipher : Cipher | String | Symbol,
                  encrypt : KeyDirection, decrypt : KeyDirection, slot : KeySlot = KeySlot::Primary,
                  allow_none : Bool = false) : self
        suite = Cipher.lookup(cipher)
        if suite.none? && !allow_none
          raise InvalidError.new("ovpn", "cipher none sends data unencrypted; pass allow_none: true to use it")
        end
        set("OVPN_NEW_KEY", Command::NewKey) do |builder|
          Ovpn.key_nvlist(builder, peer_id, slot, key_id, suite, encrypt, decrypt)
        end
        self
      end

      # Makes the secondary key the primary one (after a rekey). Raises
      # when the peer has no secondary key.
      def swap_keys(peer_id : Int) : self
        set("OVPN_SWAP_KEYS", Command::SwapKeys) { |builder| builder.number("peerid", Ovpn.check_peer_id(peer_id)) }
        self
      end

      def del_key(peer_id : Int, slot : KeySlot) : self
        set("OVPN_DEL_KEY", Command::DelKey) do |builder|
          builder.number("peerid", Ovpn.check_peer_id(peer_id))
          builder.number("slot", slot.value.to_u64)
        end
        self
      end

      # The keepalive of a peer: send a ping every `interval` seconds and
      # drop the peer (with a `DelReason::Timeout` notification) after
      # `timeout` seconds of silence; 0 turns each off.
      def keepalive(peer_id : Int, interval : Int, timeout : Int) : self
        raise InvalidError.new("ovpn", "invalid keepalive #{interval}/#{timeout}") unless interval >= 0 && timeout >= 0
        set("OVPN_SET_PEER", Command::SetPeer) do |builder|
          builder.number("interval", interval.to_u64)
          builder.number("timeout", timeout.to_u64)
          builder.number("peerid", Ovpn.check_peer_id(peer_id))
        end
        self
      end

      # Point-to-point (`:point_to_point`, the default: a `tun` device) or
      # broadcast (`:broadcast`: a `tap`-like subnet) mode. Only while the
      # interface is down (`BusyError` otherwise).
      def ifmode(mode : Symbol, multicast : Bool = true) : self
        flags = case mode
                when :point_to_point, :tun then IFF_POINTOPOINT
                when :broadcast, :tap      then IFF_BROADCAST
                else
                  raise InvalidError.new("ovpn", "unknown interface mode #{mode.inspect} (:point_to_point or :broadcast)")
                end
        flags |= IFF_MULTICAST if multicast
        set("OVPN_SET_IFMODE", Command::SetIfmode) { |builder| builder.number("ifmode", flags.to_u64) }
        self
      end

      # Brings the interface up and its link, ready to carry traffic
      # (`OVPN_START_VPN`).
      def start : self
        set("OVPN_START_VPN", Command::StartVpn) { }
        self
      end

      # The interface's counters.
      def stats : Stats
        get("OVPN_GET_STATS", Command::GetStats) { |pull| Stats.from_nvlist(pull) }
      end

      # The counters of every peer.
      def peer_stats : Array(PeerStats)
        get("OVPN_GET_PEER_STATS", Command::GetPeerStats) do |pull|
          (pull.read_nvlist_array?("peers") || [] of NVList::PullParser).map do |entry|
            PeerStats.new((entry.read_number?("peerid") || 0_u64).to_u32, Ovpn.counters(entry, "packets"), Ovpn.counters(entry, "bytes"))
          end
        end
      end

      # The ids of the peers, from `peer_stats`.
      def peers : Array(UInt32)
        peer_stats.map(&.peer_id)
      end

      # The number of notifications waiting (`OVPN_POLL_PKT`).
      def pending : Int32
        get("OVPN_POLL_PKT", Command::PollPkt) { |pull| (pull.read_number?("pending") || 0_u64).to_i32 }
      end

      # The next notification, or nil when there is none (the kernel
      # answers ENOENT). The kernel keeps 32 of them.
      def next_notification : Notification?
        get("OVPN_GET_PKT", Command::GetPkt) { |pull| Notification.from_nvlist(pull) }
      rescue NotFoundError
        nil
      end

      # Yields the notifications waiting now.
      def each_notification(& : Notification ->) : Nil
        while event = next_notification
          yield event
        end
      end

      private def set(op : String, command : Command, & : NVList::Builder ->) : Nil
        {% if flag?(:freebsd) %}
          if command.start_vpn?
            NV.drvspec_set(op, @name, command.value, nil)
            return
          end
          builder = NVList::Builder.new
          begin
            yield builder
            NV.pack(op, builder) do |bytes|
              raise InvalidError.new(op, "#{op}: request too large (#{bytes.size} > #{MAX_REQUEST_SIZE} bytes)") if bytes.size > MAX_REQUEST_SIZE
              NV.drvspec_set(op, @name, command.value, bytes)
            end
          ensure
            builder.close
          end
        {% else %}
          raise UnsupportedPlatformError.new
        {% end %}
      end

      private def get(op : String, command : Command, & : NVList::PullParser -> T) : T forall T
        {% if flag?(:freebsd) %}
          reply = NV.drvspec_get(op, @name, command.value)
          NV.unpack(op, reply) { |pull| yield pull }
        {% else %}
          raise UnsupportedPlatformError.new
        {% end %}
      end
    end
  end

  class Interface
    # True for an ovpn(4) interface (`ovpn0`, `ovpnc1`, …).
    def ovpn? : Bool
      kind == "openvpn" || kind == "ovpn" || @name.starts_with?("ovpn")
    end

    # The OpenVPN DCO control surface of this interface (see
    # `Ovpn::Device`). Raises `InvalidError` for other interfaces.
    def ovpn : Ovpn::Device
      raise InvalidError.new("ovpn", "#{@name} is not an ovpn interface") unless ovpn?
      Ovpn::Device.new(@name)
    end
  end
end
