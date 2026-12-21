require "openssl"

module FreeBSD::Unbound
  lib LibUnboundControl
    AF_UNIX       =          1
    SOCK_STREAM   =          1
    SOCK_CLOEXEC  = 0x10000000
    SOCK_NONBLOCK = 0x20000000

    fun connectat(fd : Int32, s : Int32, name : Void*, namelen : UInt32) : Int32
  end

  # What `status` reports.
  struct Status
    getter version : String
    getter pid : Int32?
    getter? running : Bool
    # Every `key: value` line of the reply (`uptime`, `threads`, ...).
    getter fields : Hash(String, String)

    def initialize(@version : String, @pid : Int32?, @running : Bool, @fields : Hash(String, String))
    end

    def self.parse(text : String) : Status
      fields = {} of String => String
      text.each_line do |line|
        key, sep, value = line.partition(": ")
        fields[key] = value.strip if sep == ": " && !key.includes?(' ')
      end
      pid = text.match(/\(pid (\d+)\)/).try(&.[1].to_i)
      new(fields["version"]? || "", pid, text.includes?("is running"), fields)
    end
  end

  # The unbound remote-control protocol (`UBCT1`), the same one
  # local-unbound-control(8) speaks: connect, send `UBCT1 <command>\n`
  # (plus data lines and an end-of-transmission line for the bulk
  # commands), read the answer until the server closes.
  #
  # local_unbound(8) listens on the unix socket `/var/run/local_unbound.ctl`
  # with `control-use-cert: no` (see `/var/unbound/control.conf`), reachable
  # by root. For a TCP control interface (`host@port`) pass a TLS context;
  # see `Control.tls_context`.
  #
  # ```
  # control = FreeBSD::Unbound::Control.new
  # control.local_data(Record.a("web.lab.example", "10.0.0.5"))
  # control.status.running? # => true
  # ```
  #
  # Every command that unbound answers with `error ...` raises
  # `CommandError`; failure to connect raises `ConnectionError`.
  class Control
    DEFAULT_SOCKET = "/var/run/local_unbound.ctl"
    VERSION        = 1
    END_OF_DATA    = "\u0004\n"

    getter address : String
    getter timeout : Time::Span
    @connector : Proc(IO)? = nil

    # *address* is a unix socket path or `host@port` / `host:port`.
    # A *tls* context is used for the TCP form only, and the TCP form
    # **requires** it: the control protocol (local data, reload, ...) is
    # unauthenticated without TLS client certificates, so a TCP address
    # without a context raises `InvalidError` unless *insecure* is true
    # (loopback tests, a network you fully control). The server
    # certificate must be valid for the *host* of the address.
    def initialize(@address : String = DEFAULT_SOCKET, @timeout : Time::Span = 5.seconds,
                   @tls : OpenSSL::SSL::Context::Client? = nil, *, @insecure : Bool = false)
    end

    # A control channel that gets its connections from *connector* (one call
    # per command: unbound closes the connection after each answer). For a
    # process that cannot open paths: `Control.at` connects relative to a
    # directory descriptor, `Control.connected` serves one command on a
    # socket that was connected earlier. A failing connector raises
    # `IO::Error`, which becomes `ConnectionError`.
    def initialize(@connector : Proc(IO), @timeout : Time::Span = 5.seconds)
      @address = "(connector)"
      @tls = nil
      @insecure = false
    end

    # A control channel that connects to the unix socket *name* inside the
    # directory *directory* with `connectat(2)`, so it works in capability
    # mode with a directory descriptor opened before `cap_enter` (rights
    # `CAP_LOOKUP | CAP_CONNECTAT`). *name* is one path component, e.g.
    # `local_unbound.ctl`. The caller keeps *directory* open.
    #
    # ```
    # dir = FreeBSD::SafeFS.open_dir("/var/run")
    # control = FreeBSD::Unbound::Control.at(dir, "local_unbound.ctl")
    # FreeBSD::Capsicum.sandbox!
    # control.status
    # ```
    def self.at(directory : Int32 | IO::FileDescriptor, name : String = File.basename(DEFAULT_SOCKET),
                timeout : Time::Span = 5.seconds) : Control
      fd = directory.is_a?(IO::FileDescriptor) ? directory.fd : directory
      if name.empty? || name.includes?('/') || name.includes?('\0') || name.bytesize > 100
        raise InvalidError.new("control socket name must be one path component: #{name.inspect}")
      end
      holder = directory.is_a?(IO::FileDescriptor) ? directory : nil
      new(-> : IO {
        raise IO::Error.new("the control directory descriptor was closed") if holder.try(&.closed?)
        connect_at(fd, name, timeout)
      }, timeout)
    end

    # A control channel over one already connected stream socket. unbound
    # answers one command per connection, so this serves exactly one command;
    # the next raises `ConnectionError`.
    def self.connected(socket : IO, timeout : Time::Span = 5.seconds) : Control
      pending = socket.as(IO?)
      new(-> : IO {
        io = pending
        raise IO::Error.new("the connected control socket was used already") unless io
        pending = nil
        io
      }, timeout)
    end

    # :nodoc:
    # socket(2) + connectat(2) on a non-blocking unix stream socket.
    def self.connect_at(directory : Int32, name : String, timeout : Time::Span) : IO::FileDescriptor
      fd = LibC.socket(LibUnboundControl::AF_UNIX, LibUnboundControl::SOCK_STREAM | LibUnboundControl::SOCK_CLOEXEC | LibUnboundControl::SOCK_NONBLOCK, 0)
      raise IO::Error.from_errno("socket") if fd < 0
      # struct sockaddr_un: u8 len, u8 family, char path[104]
      addr = Bytes.new(106, 0_u8)
      addr[0] = (2 + name.bytesize + 1).to_u8
      addr[1] = LibUnboundControl::AF_UNIX.to_u8
      name.to_slice.copy_to(addr + 2)
      if LibUnboundControl.connectat(directory, fd, addr.to_unsafe.as(Void*), addr.size.to_u32) != 0
        errno = Errno.value
        LibC.close(fd)
        raise IO::Error.from_os_error("connectat #{name}", errno)
      end
      io = IO::FileDescriptor.new(handle: fd, blocking: false)
      io.read_timeout = io.write_timeout = timeout
      io
    end

    # A client context for a TLS control interface: client *cert* and
    # *key* (unbound-control's `control-cert-file` / `control-key-file`)
    # and the server certificate *ca*.
    def self.tls_context(cert : String, key : String, ca : String) : OpenSSL::SSL::Context::Client
      context = OpenSSL::SSL::Context::Client.new
      context.certificate_chain = cert
      context.private_key = key
      context.ca_certificates = ca
      context
    end

    def status : Status
      Status.parse(command("status"))
    end

    # Adds a record (`local_data`). Needs a local zone or the
    # default zone behaviour to answer from it.
    def local_data(record : Record | String) : Nil
      command("local_data #{record}")
    end

    # Adds many records in one round trip (`local_datas`).
    def local_datas(records : Enumerable(Record | String)) : Nil
      command("local_datas", records.map(&.to_s))
    end

    # Removes all data at and below *name* (`local_data_remove`).
    def local_data_remove(name : String) : Nil
      command("local_data_remove #{Record.fqdn(name)}")
    end

    def local_datas_remove(names : Enumerable(String)) : Nil
      command("local_datas_remove", names.map { |name| Record.fqdn(name) })
    end

    def local_zone(name : String, type : ZoneType = ZoneType::Static) : Nil
      command("local_zone #{Record.fqdn(name)} #{type.keyword}")
    end

    def local_zone_remove(name : String) : Nil
      command("local_zone_remove #{Record.fqdn(name)}")
    end

    # Local data currently held (`list_local_data`), including anything
    # from the configuration.
    def list_local_data : Array(Record)
      command("list_local_data").each_line.reject(&.blank?).map { |line| Record.parse(line) }.to_a
    end

    # Local zones as `{name, type}` (`list_local_zones`).
    def list_local_zones : Array({String, ZoneType})
      command("list_local_zones").each_line.reject(&.blank?).map do |line|
        name, type = line.strip.split(/\s+/, 2)
        {name, ZoneType.parse_keyword(type)}
      end.to_a
    end

    # Re-reads the configuration and flushes the cache (`reload`). Live
    # `local_data` that is not also in the config is lost.
    def reload : Nil
      command("reload")
    end

    # Drops cached answers for *name* (`flush`).
    def flush(name : String) : Nil
      command("flush #{Record.fqdn(name)}")
    end

    # Sends one command and returns the reply text. *data* lines follow
    # the command for the `*_datas` / `*_zones` bulk forms. Raises
    # `CommandError` when the reply starts with `error`.
    def command(line : String, data : Array(String)? = nil) : String
      raise InvalidError.new("bad control command #{line.inspect}") if line.matches?(/[\x00\r\n]/)
      data.try(&.each { |item| raise InvalidError.new("bad control data #{item.inspect}") if item.matches?(/[\x00\r\n\x04]/) })
      reply = exchange(line, data)
      raise CommandError.new(line.split(' ', 2).first, reply.strip) if reply.starts_with?("error")
      reply
    end

    private def exchange(line : String, data : Array(String)?) : String
      socket = connect
      begin
        socket << "UBCT#{VERSION} " << line << '\n'
        if data
          data.each { |item| socket << item << '\n' }
          socket << END_OF_DATA
        end
        socket.flush
        socket.gets_to_end
      rescue ex : IO::Error | OpenSSL::SSL::Error
        raise ConnectionError.new(@address, "unbound control #{@address}: #{ex.message}", ex)
      ensure
        socket.close rescue nil
      end
    end

    private def connect : IO
      if connector = @connector
        connector.call
      elsif @address.starts_with?('/')
        unix = UNIXSocket.new(@address)
        unix.read_timeout = unix.write_timeout = @timeout
        unix
      else
        host, _, port = @address.rpartition(/[@:]/)
        raise InvalidError.new("control address needs host@port: #{@address.inspect}") if host.empty? || port.to_i?.nil?
        context = @tls
        unless context || @insecure
          raise InvalidError.new("control address #{@address.inspect} is TCP: pass a TLS context (Control.tls_context) or insecure: true")
        end
        tcp = TCPSocket.new(host, port.to_i, connect_timeout: @timeout)
        tcp.read_timeout = tcp.write_timeout = @timeout
        if context
          context.verify_mode = OpenSSL::SSL::VerifyMode::PEER
          OpenSSL::SSL::Socket::Client.new(tcp, context, sync_close: true, hostname: host)
        else
          tcp
        end
      end
    rescue ex : Socket::Error | IO::Error | OpenSSL::SSL::Error
      hint = ex.is_a?(File::Error) || ex.message.to_s.includes?("ermission") ? " (is local_unbound running, and are you root?)" : ""
      raise ConnectionError.new(@address, "cannot reach unbound at #{@address}: #{ex.message}#{hint}", ex)
    end
  end
end
