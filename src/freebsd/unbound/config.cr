module FreeBSD::Unbound
  # A `forward-zone:` clause: send queries for *name* to *addresses*.
  struct ForwardZone
    getter name : String
    getter addresses : Array(String)
    getter? first : Bool
    getter? tls : Bool

    # *addresses* are `ip`, `ip@port` or, with *tls*, `ip@port#auth-name`.
    def initialize(name : String, @addresses : Array(String), @first : Bool = false, @tls : Bool = false)
      @name = name == "." ? "." : Record.fqdn(name)
      raise InvalidError.new("forward zone without addresses") if @addresses.empty?
      @addresses.each { |address| Config.check_value(address) }
    end

    def render : String
      String.build do |io|
        io << "forward-zone:\n"
        io << %(    name: "#{@name}"\n)
        @addresses.each { |address| io << "    forward-addr: #{address}\n" }
        io << "    forward-first: yes\n" if first?
        io << "    forward-tls-upstream: yes\n" if tls?
      end
    end
  end

  # A `stub-zone:` clause: ask the given authoritative servers directly.
  struct StubZone
    getter name : String
    getter addresses : Array(String)
    getter? first : Bool

    def initialize(name : String, @addresses : Array(String), @first : Bool = false)
      @name = Record.fqdn(name)
      raise InvalidError.new("stub zone without addresses") if @addresses.empty?
      @addresses.each { |address| Config.check_value(address) }
    end

    def render : String
      String.build do |io|
        io << "stub-zone:\n"
        io << %(    name: "#{@name}"\n)
        @addresses.each { |address| io << "    stub-addr: #{address}\n" }
        io << "    stub-first: yes\n" if first?
      end
    end
  end

  # Builds unbound.conf(5) text: a `server:` clause (interfaces, access
  # control, free-form options), local zones with their records, forward
  # and stub zones. Nothing here talks to a running server.
  #
  # ```
  # config = Unbound::Config.new
  # config.interface("127.0.0.1").interface("10.0.0.1")
  # config.access_control("10.0.0.0/24", "allow")
  # config.option("do-ip6", "no")
  # config << zone << Unbound::ForwardZone.new(".", ["9.9.9.9@853#dns.quad9.net"], tls: true)
  # config.write("/var/unbound/conf.d/lab.conf") # => true if the file changed
  # ```
  class Config
    HEADER = "# Managed by freebsd.cr (FreeBSD::Unbound); do not edit.\n"

    ACCESS_ACTIONS = %w[deny refuse allow allow_setrd allow_snoop allow_cookie deny_non_local refuse_non_local]

    getter zones : Array(Zone) = [] of Zone
    getter forwards : Array(ForwardZone) = [] of ForwardZone
    getter stubs : Array(StubZone) = [] of StubZone
    getter interfaces : Array(String) = [] of String
    getter access_controls : Array({String, String}) = [] of {String, String}
    getter options : Array({String, String}) = [] of {String, String}

    # :nodoc:
    def self.check_value(value : String) : Nil
      raise InvalidError.new("bad config value #{value.inspect}") if value.empty? || value.matches?(/[\x00-\x1f"'\\]/)
    end

    # Adds an `interface:` (address, `addr@port`).
    def interface(address : String) : self
      Config.check_value(address)
      @interfaces << address
      self
    end

    # Adds an `access-control:` line. *netblock* is a CIDR such as
    # `10.0.0.0/24`, *action* one of `deny`, `refuse`, `allow`, ...
    def access_control(netblock : String, action : String) : self
      Config.check_value(netblock)
      raise InvalidError.new("bad access-control action #{action.inspect}") unless ACCESS_ACTIONS.includes?(action)
      @access_controls << {netblock, action}
      self
    end

    # `server:` options that load files or code, change the process
    # identity or the files it writes, or weaken DNSSEC (unbound.conf(5)):
    # `include`/`include-toplevel` (read any file or glob as configuration),
    # `module-config`, `python-script`, `dynlib-file` (load code),
    # `chroot`, `directory`, `username`, `pidfile`, `logfile`, `root-hints`,
    # `trust-anchor`, `trusted-keys-file`, `domain-insecure`,
    # `val-permissive-mode`, `tls-cert-bundle`, `tls-session-ticket-keys`,
    # `shm-key`.
    UNSAFE_OPTIONS = %w[
      include include-toplevel module-config python-script dynlib-file chroot directory username
      pidfile logfile root-hints trust-anchor trusted-keys-file domain-insecure val-permissive-mode
      tls-cert-bundle tls-session-ticket-keys shm-key
    ]

    # Option name prefixes that are refused as well: `control-*` (remote
    # control sockets, certificates and keys), `tls-service-*`/`ssl-service-*`
    # (private key and certificate paths), `python-*`, `dynlib-*`, `dnstap-*`
    # (socket and log paths), `cachedb-*` and `redis-*` (external backends).
    UNSAFE_OPTION_PREFIXES = %w[control- tls-service- ssl-service- python- dynlib- dnstap- cachedb- redis-]

    # Option name suffixes refused as well: anything that names a file or a
    # path (`*-file`, `*-files`, `*-path`, `*-pem`, `*-key`).
    UNSAFE_OPTION_SUFFIXES = %w[-file -files -path -pem -key]

    # True when *name* is refused by `#option` without `unsafe: true`.
    def self.unsafe_option?(name : String) : Bool
      UNSAFE_OPTIONS.includes?(name) ||
        UNSAFE_OPTION_PREFIXES.any? { |prefix| name.starts_with?(prefix) } ||
        UNSAFE_OPTION_SUFFIXES.any? { |suffix| name.ends_with?(suffix) }
    end

    # Sets any other `server:` option (`do-ip6`, `cache-min-ttl`, ...).
    # A repeated name is rendered once per call, which suits list options
    # (`private-address`); use `yes` / `no` for booleans.
    #
    # Options that load files or code or weaken DNSSEC (see `UNSAFE_OPTIONS`,
    # `UNSAFE_OPTION_PREFIXES`, `UNSAFE_OPTION_SUFFIXES`) raise
    # `UnsafeOptionError` unless *unsafe* is `true`; pass it only for names
    # and values written in your program, never from untrusted input.
    def option(name : String, value : String | Int32 | Bool, *, unsafe : Bool = false) : self
      raise InvalidError.new("bad option name #{name.inspect}") unless name.matches?(/\A[a-z0-9\-]+\z/)
      if !unsafe && Config.unsafe_option?(name)
        raise UnsafeOptionError.new("option #{name.inspect} loads files or code or weakens security; pass unsafe: true to allow it")
      end
      text = value.is_a?(Bool) ? (value ? "yes" : "no") : value.to_s
      Config.check_value(text)
      @options << {name, text}
      self
    end

    def <<(zone : Zone) : self
      @zones << zone
      self
    end

    def <<(zone : ForwardZone) : self
      @forwards << zone
      self
    end

    def <<(zone : StubZone) : self
      @stubs << zone
      self
    end

    # The complete configuration text.
    def render : String
      String.build do |io|
        io << HEADER
        unless server_empty?
          io << "server:\n"
          @interfaces.each { |address| io << "    interface: #{address}\n" }
          @access_controls.each { |(net, action)| io << "    access-control: #{net} #{action}\n" }
          @options.each { |(name, value)| io << "    #{name}: #{value}\n" }
          @zones.each do |zone|
            zone.render.each_line(chomp: false) { |line| io << "    " << line }
          end
        end
        @forwards.each { |zone| io << '\n' << zone.render }
        @stubs.each { |zone| io << '\n' << zone.render }
      end
    end

    # Writes `#render` to *path* unless it is already there. True when the
    # file changed (so the caller reloads).
    def write(path : String, mode : (Int32 | File::Permissions)? = nil) : Bool
      AtomicFile.write_if_changed(path, render, mode)
    end

    private def server_empty? : Bool
      @interfaces.empty? && @access_controls.empty? && @options.empty? && @zones.empty?
    end
  end
end
