require "base64"
require "socket"
require "../nvlist"
require "./nv_ioctl"
require "../safe_fs"

{% if flag?(:freebsd) %}
  # X25519 from the base system's libcrypto, for deriving public keys.
  @[Link("crypto")]
  lib LibWgCrypto
    EVP_PKEY_X25519 = 1034

    fun evp_pkey_new_raw_private_key = EVP_PKEY_new_raw_private_key(type : Int32, engine : Void*, key : UInt8*, size : LibC::SizeT) : Void*
    fun evp_pkey_get_raw_public_key = EVP_PKEY_get_raw_public_key(pkey : Void*, key : UInt8*, size : LibC::SizeT*) : Int32
    fun evp_pkey_free = EVP_PKEY_free(pkey : Void*)
  end
{% end %}

lib LibNet
  # <dev/wg/if_wg.h>
  struct WgDataIo
    name : UInt8[16]
    data : Void*
    size : LibC::SizeT
  end

  fun explicit_bzero(buffer : Void*, size : LibC::SizeT) : Void
end

module FreeBSD::Net
  # :nodoc:
  module IOC
    SIOCSWG = iowr('i', 210, sizeof(LibNet::WgDataIo))
    SIOCGWG = iowr('i', 211, sizeof(LibNet::WgDataIo))
  end

  # WireGuard tunnels (wg(4)): keys, the interface's private key and
  # listen port, and its peers with their endpoints and allowed IPs —
  # what wg(8) shows and sets.
  #
  # ```
  # key = FreeBSD::Net::WireGuard::Key.generate
  # wg = FreeBSD::Net.create(:wg) do
  #   private_key key
  #   listen_port 51820
  #   peer "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
  #     endpoint: "198.51.100.7:51820", allowed_ips: ["10.0.0.2/32"], keepalive: 25
  #   address "10.0.0.1/24"
  #   up
  # end
  # wg.wireguard.peers.first.endpoint # => 198.51.100.7:51820
  # ```
  module WireGuard
    KEY_SIZE = 32

    # A Curve25519 key (private, public or preshared), shown in base64 as
    # wg(8) does. `inspect` hides secret keys.
    struct Key
      getter bytes : StaticArray(UInt8, 32)
      getter? secret : Bool

      def initialize(@bytes : StaticArray(UInt8, 32), @secret : Bool = false)
      end

      def self.new(bytes : Bytes, secret : Bool = false) : Key
        raise InvalidError.new("wireguard", "a WireGuard key has #{KEY_SIZE} bytes, not #{bytes.size}") unless bytes.size == KEY_SIZE
        array = StaticArray(UInt8, 32).new(0_u8)
        array.to_slice.copy_from(bytes)
        new(array, secret)
      end

      def self.parse(value : Key, secret : Bool = false) : Key
        value
      end

      # A key in base64 (`wg genkey` output).
      def self.parse(text : String, secret : Bool = false) : Key
        text = text.strip
        bytes = text.size == 44 && text.ends_with?('=') ? (Base64.decode(text) rescue nil) : nil
        raise InvalidError.new("wireguard", "invalid WireGuard key (expected 32 bytes in base64)") unless bytes && bytes.size == KEY_SIZE
        begin
          new(bytes, secret)
        ensure
          WireGuard.wipe(bytes) # the decoded copy; the Key has its own
        end
      end

      # A new private key (`wg genkey`).
      def self.generate : Key
        bytes = Random::Secure.random_bytes(KEY_SIZE)
        bytes[0] &= 248_u8
        bytes[31] = (bytes[31] & 127_u8) | 64_u8
        new(bytes, secret: true)
      end

      # A new preshared key (`wg genpsk`).
      def self.generate_preshared : Key
        new(Random::Secure.random_bytes(KEY_SIZE), secret: true)
      end

      # The public key of this private key (`wg pubkey`).
      def public_key : Key
        {% if flag?(:freebsd) %}
          bytes = @bytes
          pkey = LibWgCrypto.evp_pkey_new_raw_private_key(LibWgCrypto::EVP_PKEY_X25519, nil, bytes.to_unsafe, KEY_SIZE)
          raise SystemError.new("wireguard", "libcrypto: cannot load the X25519 key") if pkey.null?
          begin
            result = StaticArray(UInt8, 32).new(0_u8)
            size = LibC::SizeT.new(KEY_SIZE)
            if LibWgCrypto.evp_pkey_get_raw_public_key(pkey, result.to_unsafe, pointerof(size)) != 1 || size != KEY_SIZE
              raise SystemError.new("wireguard", "libcrypto: cannot derive the public key")
            end
            Key.new(result)
          ensure
            LibWgCrypto.evp_pkey_free(pkey)
          end
        {% else %}
          raise UnsupportedPlatformError.new
        {% end %}
      end

      def zero? : Bool
        @bytes.all?(&.zero?)
      end

      # A copy of the key bytes. It is yours: `WireGuard.wipe` it when done
      # if the key is secret.
      def to_slice : Bytes
        @bytes.to_slice.dup
      end

      # Overwrites this key's bytes with zeros (`explicit_bzero`). A `Key` is
      # a value: copies of it (`Settings`, `PeerSettings`, a `Config` you
      # got, variables you assigned it to) keep their own bytes and need
      # their own `wipe`. `to_base64` / `to_s` strings cannot be wiped.
      def wipe : Nil
        WireGuard.wipe(pointerof(@bytes).as(UInt8*), KEY_SIZE)
      end

      def to_base64 : String
        Base64.strict_encode(@bytes.to_slice)
      end

      def to_s(io : IO) : Nil
        io << to_base64
      end

      def inspect(io : IO) : Nil
        io << (@secret ? "#<WireGuard::Key (secret)>" : "#<WireGuard::Key #{to_base64}>")
      end

      def ==(other : Key) : Bool
        @bytes == other.bytes
      end

      def hash(hasher)
        @bytes.hash(hasher)
      end
    end

    # A peer as the kernel reports it.
    record Peer,
      public_key : Key,
      preshared_key : Key?,
      endpoint : Socket::IPAddress?,
      allowed_ips : Array(IPAddress),
      persistent_keepalive : UInt16,
      last_handshake : Time?,
      rx_bytes : UInt64,
      tx_bytes : UInt64 do
      # True when the peer has completed a handshake.
      def connected? : Bool
        !@last_handshake.nil?
      end
    end

    # A WireGuard interface's configuration (`wg show`). The private and
    # preshared keys are only reported to root.
    record Config,
      private_key : Key?,
      public_key : Key?,
      listen_port : UInt16?,
      fwmark : UInt32?,
      peers : Array(Peer) do
      def peer?(public_key : Key | String) : Peer?
        key = Key.parse(public_key)
        @peers.find { |peer| peer.public_key == key }
      end

      # The configuration in wg(8)'s file format (`wg showconf`).
      def to_conf : String
        String.build { |io| to_conf(io) }
      end

      def to_conf(io : IO) : Nil
        io << "[Interface]\n"
        @listen_port.try { |port| io << "ListenPort = " << port << '\n' }
        @fwmark.try { |mark| io << "FwMark = 0x" << mark.to_s(16) << '\n' }
        @private_key.try { |key| io << "PrivateKey = " << key << '\n' }
        @peers.each do |peer|
          io << "\n[Peer]\n"
          io << "PublicKey = " << peer.public_key << '\n'
          peer.preshared_key.try { |key| io << "PresharedKey = " << key << '\n' unless key.zero? }
          io << "AllowedIPs = " << peer.allowed_ips.join(", ") << '\n' unless peer.allowed_ips.empty?
          peer.endpoint.try { |endpoint| io << "Endpoint = " << endpoint << '\n' }
          io << "PersistentKeepalive = " << peer.persistent_keepalive << '\n' unless peer.persistent_keepalive.zero?
        end
      end

      # :nodoc:
      def self.from_nvlist(pull : NVList::PullParser) : Config
        private_key = WireGuard.secret_key?(pull, "private-key")
        new(
          private_key: private_key,
          public_key: pull.read_binary?("public-key").try { |bytes| Key.new(bytes) },
          listen_port: pull.read_number?("listen-port").try(&.to_u16),
          fwmark: pull.read_number?("user-cookie").try(&.to_u32),
          peers: (pull.read_nvlist_array?("peers") || [] of NVList::PullParser).map { |entry| WireGuard.peer_from(entry) },
        )
      end
    end

    # :nodoc:
    # A secret key out of a reply; the `read_binary` copy is zeroed once the
    # `Key` has its own.
    def self.secret_key?(pull : NVList::PullParser, name : String) : Key?
      bytes = pull.read_binary?(name)
      return unless bytes
      begin
        Key.new(bytes, secret: true)
      ensure
        wipe(bytes)
      end
    end

    # :nodoc:
    def self.peer_from(pull : NVList::PullParser) : Peer
      handshake = pull.read_binary?("last-handshake-time").try do |bytes|
        seconds = IO::ByteFormat::SystemEndian.decode(Int64, bytes[0, 8])
        nanoseconds = IO::ByteFormat::SystemEndian.decode(Int64, bytes[8, 8])
        seconds.zero? && nanoseconds.zero? ? nil : Time.unix(seconds) + nanoseconds.nanoseconds
      end
      Peer.new(
        public_key: Key.new(pull.read_binary("public-key")),
        preshared_key: WireGuard.secret_key?(pull, "preshared-key"),
        endpoint: pull.read_binary?("endpoint").try { |bytes| endpoint_from(bytes) },
        allowed_ips: (pull.read_nvlist_array?("allowed-ips") || [] of NVList::PullParser).compact_map { |entry| allowed_ip_from(entry) },
        persistent_keepalive: (pull.read_number?("persistent-keepalive-interval") || 0_u64).to_u16,
        last_handshake: handshake,
        rx_bytes: pull.read_number?("rx-bytes") || 0_u64,
        tx_bytes: pull.read_number?("tx-bytes") || 0_u64,
      )
    end

    # :nodoc:
    def self.endpoint_from(bytes : Bytes) : Socket::IPAddress?
      return if bytes.size < 2
      family = bytes[1].to_i # sa_len, sa_family
      return unless family == AF_INET || family == AF_INET6
      Socket::IPAddress.from(bytes.to_unsafe.as(LibC::Sockaddr*), bytes.size)
    end

    private def self.allowed_ip_from(pull : NVList::PullParser) : IPAddress?
      cidr = pull.read_number?("cidr").try(&.to_i32) || return
      if bytes = pull.read_binary?("ipv4")
        IPAddress.new(AF_INET, bytes.dup, cidr)
      elsif bytes = pull.read_binary?("ipv6")
        IPAddress.new(AF_INET6, bytes.dup, cidr)
      end
    end

    # :nodoc:
    # An endpoint: `"198.51.100.7:51820"`, `"[2001:db8::7]:51820"` or
    # `"vpn.example.org:51820"` (resolved now, as wg(8) does).
    def self.parse_endpoint(value : Socket::IPAddress) : Socket::IPAddress
      value
    end

    def self.parse_endpoint(value : String) : Socket::IPAddress
      host, _, port_text = value.strip.rpartition(':')
      port = port_text.to_i?
      if host.empty? || port.nil? || !(0 < port < 65536)
        raise InvalidError.new("wireguard", "invalid endpoint #{value.inspect} (expected host:port)")
      end
      host = host[1..-2] if host.starts_with?('[') && host.ends_with?(']')
      if Socket::IPAddress.valid?(host)
        Socket::IPAddress.new(host, port)
      else
        begin
          Socket::Addrinfo.udp(host, port).first.ip_address
        rescue ex : Socket::Error
          raise InvalidError.new("wireguard", "cannot resolve endpoint #{value.inspect}: #{ex.message}")
        end
      end
    end

    # One peer to add or change, as `Settings#peer` records it.
    record PeerSettings,
      public_key : Key,
      remove : Bool = false,
      endpoint : Socket::IPAddress? = nil,
      allowed_ips : Array(IPAddress)? = nil,
      replace_allowed_ips : Bool = true,
      keepalive : UInt16? = nil,
      preshared_key : Key? = nil

    # Changes to a WireGuard interface (what `wg set` and `wg setconf`
    # change), recorded by the DSL of `Interface#configure_wireguard`,
    # `Net.create(:wg)` and `Interface#update`, or read from a wg(8)
    # configuration file with `Settings.parse` / `Settings.load`. Anything
    # left out stays as it is.
    class Settings
      @private_key : Key? = nil
      @listen_port : UInt16? = nil
      @fwmark : UInt32? = nil
      @replace_peers = false
      getter peers = [] of PeerSettings
      # `Address` and `MTU` of a wg-quick(8) file (applied by `Net::Spec`).
      getter addresses = [] of IPAddress
      getter mtu : UInt32? = nil

      def private_key : Key?
        @private_key
      end

      def listen_port : UInt16?
        @listen_port
      end

      def fwmark : UInt32?
        @fwmark
      end

      def replace_peers? : Bool
        @replace_peers
      end

      # The interface's private key (a `Key` or base64); its public key is
      # derived from it.
      def private_key(key : Key | String) : Nil
        @private_key = Key.parse(key, secret: true)
      end

      # The UDP port to listen on (0 picks one).
      def listen_port(port : Int) : Nil
        raise InvalidError.new("wireguard", "invalid listen port #{port}") unless 0 <= port <= 65535
        @listen_port = port.to_u16
      end

      # The socket's user cookie (wg(8)'s `fwmark`); 0 turns it off.
      def fwmark(value : Int) : Nil
        raise InvalidError.new("wireguard", "invalid fwmark #{value}") unless 0 <= value <= UInt32::MAX
        @fwmark = value.to_u32
      end

      # Removes peers not listed in these settings.
      def replace_peers(value : Bool = true) : Nil
        @replace_peers = value
      end

      # Adds a peer or changes an existing one. `allowed_ips` replaces the
      # peer's list unless `replace_allowed_ips: false`; `keepalive` is the
      # persistent keepalive in seconds (0 turns it off).
      def peer(public_key : Key | String, *, endpoint : String | Socket::IPAddress? = nil,
               allowed_ips : Enumerable(String | IPAddress)? = nil, replace_allowed_ips : Bool = true,
               keepalive : Int? = nil, preshared_key : Key | String? = nil) : Nil
        if keepalive && !(0 <= keepalive <= 65535)
          raise InvalidError.new("wireguard", "invalid persistent keepalive #{keepalive}")
        end
        @peers << PeerSettings.new(
          public_key: Key.parse(public_key),
          endpoint: endpoint.try { |value| WireGuard.parse_endpoint(value) },
          allowed_ips: allowed_ips.try &.map { |address| IPAddress.parse(address) }.to_a,
          replace_allowed_ips: replace_allowed_ips,
          keepalive: keepalive.try(&.to_u16),
          preshared_key: preshared_key.try { |key| Key.parse(key, secret: true) },
        )
      end

      def remove_peer(public_key : Key | String) : Nil
        @peers << PeerSettings.new(public_key: Key.parse(public_key), remove: true)
      end

      def empty? : Bool
        @private_key.nil? && @listen_port.nil? && @fwmark.nil? && !@replace_peers && @peers.empty?
      end

      # Overwrites the private key and every preshared key held by these
      # settings with zeros (call it once the settings are applied). Strings
      # you passed in (`private_key("…")`) or read with `parse` / `load`
      # are Crystal Strings, which cannot be wiped reliably: the config text
      # and key strings stay in memory until the GC reuses them.
      def wipe : Nil
        if @private_key
          @private_key = Key.new(StaticArray(UInt8, 32).new(0_u8), true)
        end
        @peers.map! do |peer|
          peer.preshared_key ? peer.copy_with(preshared_key: Key.new(StaticArray(UInt8, 32).new(0_u8), true)) : peer
        end
      end

      # Reads a wg(8) configuration file (`wg setconf` / `wg showconf`
      # format). wg-quick(8)'s `Address` and `MTU` are kept (see
      # `#addresses`, `#mtu`); its other keys (`DNS`, `Table`, `PostUp`, …)
      # raise `InvalidError`. `replace: true` (as `wg setconf`) removes
      # peers not in the file, `false` adds to them (`wg addconf`).
      def self.parse(text : String, replace : Bool = true) : Settings
        settings = new
        settings.replace_peers if replace
        Parser.new(settings).parse(text)
        settings
      end

      # Reads and parses a configuration file. The file is opened without
      # following a symlink in its last component. When it holds key
      # material (`PrivateKey`, `PresharedKey`) it must also be owned by
      # root or the calling user and not accessible by group or others
      # (mode `0600`, as `wg-quick` expects); otherwise `InvalidError` is
      # raised. `check_permissions: false` turns the ownership and mode
      # check off (the symlink refusal stays).
      def self.load(path : String | Path, replace : Bool = true, check_permissions : Bool = true) : Settings
        text = begin
          SafeFS.read_file(nil, path.to_s, max: 1024 * 1024) ||
          raise InvalidError.new("wireguard", "cannot read #{path}: no such file")
        rescue ex : SafeFS::Error
          raise InvalidError.new("wireguard", "cannot read #{path}: #{ex.message}")
        end
        begin
          check_key_file!(path.to_s, text) if check_permissions
          parse(text, replace)
        ensure
          # Best effort: the file's own text (we own this String) is zeroed.
          # The line and value Strings the parser cut from it, and the
          # strings of the `Key`s it parsed, cannot be reached and stay on
          # the heap until the GC reuses them.
          WireGuard.wipe(text.to_unsafe, text.bytesize)
        end
      end

      private def self.check_key_file!(path : String, text : String) : Nil
        return unless text.each_line.any?(&.matches?(/\A\s*(PrivateKey|PresharedKey)\s*=/i))
        info = File.info(path, follow_symlinks: false)
        mode = info.permissions.value
        if mode & 0o077 != 0
          raise InvalidError.new("wireguard", "#{path} holds keys but is accessible by group or others (mode #{mode.to_s(8)}); chmod 600 it")
        end
        owner = info.owner_id.to_u32
        unless owner == 0 || owner == LibC.getuid
          raise InvalidError.new("wireguard", "#{path} holds keys but is owned by uid #{owner}")
        end
      end

      # :nodoc:
      def to_nvlist(builder : NVList::Builder) : Nil
        @private_key.try { |key| WireGuard.add_key(builder, "private-key", key) }
        @listen_port.try { |port| builder.number("listen-port", port.to_u64) }
        @fwmark.try { |mark| builder.number("user-cookie", mark.to_u64) }
        builder.bool("replace-peers", true) if @replace_peers
        return if @peers.empty?
        builder.nvlist_array("peers", @peers) do |child, peer|
          child.binary("public-key", peer.public_key.to_slice)
          if peer.remove
            child.bool("remove", true)
            next
          end
          peer.endpoint.try { |endpoint| child.binary("endpoint", WireGuard.sockaddr(endpoint)) }
          peer.preshared_key.try { |key| WireGuard.add_key(child, "preshared-key", key) }
          peer.keepalive.try { |seconds| child.number("persistent-keepalive-interval", seconds.to_u64) }
          if ips = peer.allowed_ips
            child.bool("replace-allowedips", true) if peer.replace_allowed_ips
            unless ips.empty?
              child.nvlist_array("allowed-ips", ips) do |entry, address|
                entry.binary(address.inet6? ? "ipv6" : "ipv4", address.bytes)
                entry.number("cidr", address.prefix.to_u64)
              end
            end
          end
        end
      end

      # wg(8) configuration file reader.
      private class Parser
        QUICK_ONLY = %w[dns table preup postup predown postdown saveconfig]

        def initialize(@settings : Settings)
          @section = ""
          @line = 0
          @peer = {} of String => String
        end

        def parse(text : String) : Nil
          text.each_line do |raw|
            @line += 1
            line = raw.split('#', 2)[0].strip
            next if line.empty?
            if line.starts_with?('[') && line.ends_with?(']')
              finish_peer
              @section = line[1..-2].strip.downcase
              fail("unknown section [#{line[1..-2]}]") unless @section.in?("interface", "peer")
              next
            end
            key, equals, value = line.partition('=')
            fail("expected key = value") if equals.empty?
            assign(key.strip.downcase, value.strip)
          end
          finish_peer
        end

        private def assign(key : String, value : String) : Nil
          case @section
          when "interface" then interface_key(key, value)
          when "peer"
            fail("unknown peer key #{key}") unless key.in?("publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive")
            fail("#{key} given twice") if @peer.has_key?(key)
            @peer[key] = value
          else
            fail("#{key} outside a section")
          end
        end

        private def interface_key(key : String, value : String) : Nil
          wrap do
            case key
            when "privatekey" then @settings.private_key(value)
            when "listenport" then @settings.listen_port(number(value))
            when "fwmark"     then @settings.fwmark(value == "off" ? 0 : number(value))
            when "address"
              value.split(',').each { |part| @settings.addresses << IPAddress.parse(part.strip) unless part.strip.empty? }
            when "mtu" then @settings.mtu = number(value).to_u32
            else
              fail(key.in?(QUICK_ONLY) ? "wg-quick's #{key} is not supported" : "unknown interface key #{key}")
            end
          end
        end

        private def finish_peer : Nil
          return unless @section == "peer"
          peer = @peer
          @peer = {} of String => String
          public_key = peer["publickey"]? || fail("[Peer] without PublicKey")
          wrap do
            keepalive = peer["persistentkeepalive"]?.try { |value| value == "off" ? 0 : number(value) }
            ips = peer["allowedips"]?.try &.split(',').map(&.strip).reject(&.empty?)
            @settings.peer(public_key,
              endpoint: peer["endpoint"]?, allowed_ips: ips || [] of String,
              keepalive: keepalive, preshared_key: peer["presharedkey"]?)
          end
        end

        private def number(value : String) : Int64
          (value.starts_with?("0x") ? value[2..].to_i64?(16) : value.to_i64?) || fail("invalid number")
        end

        private def wrap(&) : Nil
          yield
        rescue ex : InvalidError
          fail(ex.message.to_s.sub(/\Awireguard: /, ""))
        end

        private def fail(message : String) : NoReturn
          raise InvalidError.new("wireguard", "line #{@line}: #{message}")
        end
      end

      protected setter mtu
    end

    # :nodoc:
    # Zeroes `bytes` in a way the compiler does not remove.
    def self.wipe(bytes : Bytes) : Nil
      wipe(bytes.to_unsafe, bytes.size)
    end

    # :nodoc:
    def self.wipe(pointer : UInt8*, size : Int) : Nil
      {% if flag?(:freebsd) %}
        LibNet.explicit_bzero(pointer.as(Void*), LibC::SizeT.new(size))
      {% else %}
        pointer.clear(size)
      {% end %}
    end

    # :nodoc:
    # Adds a key as a binary: the temporary copy is zeroed right after libnv
    # has taken its own (which `NV.wipe` zeroes later).
    def self.add_key(builder : NVList::Builder, name : String, key : Key) : Nil
      slice = key.to_slice
      begin
        builder.binary(name, slice)
      ensure
        wipe(slice)
      end
    end

    # :nodoc:
    def self.sockaddr(address : Socket::IPAddress) : Bytes
      bytes = Bytes.new(address.to_unsafe.as(UInt8*), address.size).dup
      bytes[0] = bytes.size.to_u8 # sa_len, which Crystal leaves 0
      bytes
    end

    # :nodoc:
    # SIOCGWG / SIOCSWG on `name`.
    def self.ioctl(op : String, request : UInt64, name : String, data : Bytes?) : LibC::SizeT
      io = LibNet::WgDataIo.new
      Net.copy_name(pointerof(io).as(UInt8*), name) # wgd_name is first
      io.data = data.try(&.to_unsafe.as(Void*)) || Pointer(Void).null
      io.size = LibC::SizeT.new(data.try(&.size) || 0)
      begin
        Net.ioctl(op, request, pointerof(io), name)
      rescue ex : Error
        # Other interfaces refuse it (EINVAL, or ENOTTY without a handler);
        # wg(4) itself never answers SIOCGWG with these.
        if request == IOC::SIOCGWG && ex.errno.in?(Errno::EINVAL, Errno::ENOTTY, Errno::EOPNOTSUPP)
          raise InvalidError.new(op, "#{name} is not a WireGuard interface", ex.errno)
        end
        raise ex
      end
      io.size
    end
  end

  class Interface
    # The WireGuard configuration of this wg(4) interface (`wg show`).
    # Raises `InvalidError` for other interfaces.
    def wireguard : WireGuard::Config
      {% if flag?(:freebsd) %}
        loop do
          size = WireGuard.ioctl("SIOCGWG", IOC::SIOCGWG, @name, nil)
          buffer = Bytes.new(size)
          begin
            size = WireGuard.ioctl("SIOCGWG", IOC::SIOCGWG, @name, buffer)
          rescue ex : SystemError
            next if ex.errno == Errno::ENOSPC # a peer was added in between
            raise ex
          end
          reply = LibNv.nvlist_unpack(buffer.to_unsafe.as(Void*), size, 0)
          raise SystemError.new("SIOCGWG", "SIOCGWG: cannot unpack the kernel's reply") if reply.null?
          begin
            return WireGuard::Config.from_nvlist(NVList::PullParser.new(reply))
          ensure
            NV.wipe_nvlist(reply) # libnv's own copy holds the private key too
            LibNv.nvlist_destroy(reply)
            buffer.fill(0_u8)
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # True for a wg(4) interface.
    def wireguard? : Bool
      wireguard
      true
    rescue InvalidError
      false
    end

    # Changes the WireGuard settings recorded by the block (see
    # `WireGuard::Settings`). Needs root.
    #
    # ```
    # wg.configure_wireguard do
    #   listen_port 51821
    #   peer peer_key, endpoint: "198.51.100.7:51820", allowed_ips: ["10.0.0.2/32"]
    #   remove_peer old_key
    # end
    # ```
    def configure_wireguard(&) : self
      settings = WireGuard::Settings.new
      with settings yield settings
      configure_wireguard(settings)
    end

    def configure_wireguard(settings : WireGuard::Settings) : self
      {% if flag?(:freebsd) %}
        raise InvalidError.new("SIOCSWG", "#{@name} is not a WireGuard interface") unless wireguard?
        builder = NVList::Builder.new
        begin
          settings.to_nvlist(builder)
          size = LibC::SizeT.new(0)
          packed = LibNv.nvlist_pack(builder.to_unsafe, pointerof(size))
          raise SystemError.new("SIOCSWG", "SIOCSWG: nvlist_pack failed") if packed.null?
          begin
            WireGuard.ioctl("SIOCSWG", IOC::SIOCSWG, @name, Bytes.new(packed.as(UInt8*), size))
          ensure
            LibNet.explicit_bzero(packed, size)
            LibC.free(packed)
          end
        ensure
          NV.wipe(builder)
          builder.close
        end
        self
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Applies a wg(8) configuration file, like `wg setconf` (or `wg
    # addconf` with `replace: false`). wg-quick's `Address` and `MTU` are
    # applied too. See `WireGuard::Settings.load` for `check_permissions`.
    def load_wireguard_config(path : String | Path, replace : Bool = true, check_permissions : Bool = true) : self
      settings = WireGuard::Settings.load(path, replace, check_permissions)
      configure_wireguard(settings)
      settings.mtu.try { |value| self.mtu = value }
      settings.addresses.each { |address| add_address(address) }
      reload
    end
  end
end
