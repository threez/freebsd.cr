module FreeBSD::Unbound
  # How a local zone answers (`local-zone:` types of unbound.conf(5)).
  enum ZoneType
    Deny
    Refuse
    Static
    Transparent
    TypeTransparent
    Redirect
    Inform
    InformDeny
    InformRedirect
    AlwaysTransparent
    AlwaysRefuse
    AlwaysNxdomain
    AlwaysNull
    NoDefault

    # The keyword unbound uses: `type_transparent`, `always_nxdomain`, ...
    def keyword : String
      to_s.underscore
    end

    def self.parse_keyword(text : String) : ZoneType
      parse(text.delete('_'))
    rescue ArgumentError
      raise InvalidError.new("unknown local-zone type #{text.inspect}")
    end
  end

  # A local zone and its records. The same data goes to the running
  # server (`#apply`, control commands) and to a conf.d file
  # (`#persist`), because unbound forgets live `local_data` on restart.
  class Zone
    getter name : String
    getter type : ZoneType
    getter records : Array(Record) = [] of Record

    def initialize(name : String, @type : ZoneType = ZoneType::Static)
      @name = Record.fqdn(name)
    end

    # Adds a record (an identical one is not added twice).
    def <<(record : Record) : self
      @records << record unless @records.includes?(record)
      self
    end

    # Replaces every record of the same owner and type with *record*
    # (the usual "set the A record of this host").
    def set(record : Record) : self
      @records.reject! { |existing| existing.key == record.key }
      @records << record
      self
    end

    # Removes all records of *name*, or only of *type* when given.
    def delete(name : String, type : String? = nil) : self
      owner = Record.fqdn(name).downcase
      @records.reject! { |existing| existing.name.downcase == owner && (type.nil? || existing.type == type.upcase) }
      self
    end

    # Config text: the `local-zone:` line, then one `local-data:` per record.
    def render : String
      String.build do |io|
        io << %(local-zone: "#{@name}" #{@type.keyword}\n)
        @records.each { |record| io << %(local-data: '#{record}'\n) }
      end
    end

    # Writes the zone to *path* (a conf.d file included by unbound.conf)
    # unless it already holds exactly this. True when the file changed, so
    # the caller knows whether a reload is due.
    def persist(path : String, mode : (Int32 | File::Permissions)? = nil) : Bool
      AtomicFile.write_if_changed(path, config_text, mode)
    end

    # The text of the conf.d file `persist` writes: the managed-file header
    # and a `server:` clause holding `render`.
    def config_text : String
      body = render.each_line(chomp: false).map { |line| "    #{line}" }.join
      "#{Config::HEADER}server:\n#{body}"
    end

    # Pushes the zone to a running server: `local_zone`, then all records.
    def apply(control : Control) : Nil
      control.local_zone(@name, @type)
      control.local_datas(@records) unless @records.empty?
    end

    # Removes the zone and its data from a running server.
    def unapply(control : Control) : Nil
      control.local_zone_remove(@name)
    end
  end
end
