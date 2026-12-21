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

    # Sets any other `server:` option (`do-ip6`, `cache-min-ttl`, ...).
    # A repeated name is rendered once per call, which suits list options
    # (`private-address`); use `yes` / `no` for booleans.
    #
    # *name* is only checked to be a plain option name, not against a list
    # of allowed options: `include`, `chroot`, `directory`, `username`,
    # `python-script`, `module-config` and the `*-file` options all render
    # (they can load files or code into unbound). Never pass an option name
    # from untrusted input.
    def option(name : String, value : String | Int32 | Bool) : self
      raise InvalidError.new("bad option name #{name.inspect}") unless name.matches?(/\A[a-z0-9\-]+\z/)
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
