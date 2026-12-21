module FreeBSD::Unbound
  # One resource record in master-file presentation format, as accepted by
  # `local-data:` and the control command `local_data`.
  #
  # Build records with the typed constructors; they validate names and
  # addresses so a rendered line can never break out of its config string.
  # The raw constructor (and `Record.parse`) takes *rdata* as written: it
  # refuses quotes, line breaks, NUL and an unpaired trailing backslash, but
  # does not check that the data is valid for the record type.
  #
  # ```
  # Record.a("web.lab.example", "10.0.0.5").to_s
  # # => "web.lab.example. 3600 IN A 10.0.0.5"
  # ```
  struct Record
    DEFAULT_TTL = 3600

    getter name : String
    getter ttl : Int32
    getter type : String
    getter rdata : String

    # Raw constructor; *name* is made fully qualified. Prefer the typed
    # constructors, which also validate *rdata*.
    def initialize(name : String, @ttl : Int32, @type : String, @rdata : String)
      @name = Record.fqdn(name)
      raise InvalidError.new("bad TTL #{@ttl}") if @ttl < 0
      raise InvalidError.new("bad record type #{@type.inspect}") unless @type.matches?(/\A[A-Z0-9]+\z/)
      raise InvalidError.new("bad record data #{@rdata.inspect}") if @rdata.empty? || @rdata.matches?(/['\n\r\x00]/)
      raise InvalidError.new("bad record data #{@rdata.inspect}: unpaired backslash") if Record.dangling_backslash?(@rdata)
    end

    # True when *text* ends in a backslash that escapes nothing: inside the
    # single-quoted `local-data:` string it would escape the closing quote
    # and swallow the following config lines. A backslash followed by any
    # character (`\"`, `\\`, `\039`) is an escape pair and fine.
    # :nodoc:
    def self.dangling_backslash?(text : String) : Bool
      pending = false
      text.each_char { |char| pending = pending ? false : char == '\\' }
      pending
    end

    def self.a(name : String, address : String, ttl : Int32 = DEFAULT_TTL) : Record
      new(name, ttl, "A", ip(address, :inet))
    end

    def self.aaaa(name : String, address : String, ttl : Int32 = DEFAULT_TTL) : Record
      new(name, ttl, "AAAA", ip(address, :inet6))
    end

    # PTR for *name* (an owner such as `5.0.0.10.in-addr.arpa`) pointing at
    # *target*. Use `.ptr_for` to derive the owner from an address.
    def self.ptr(name : String, target : String, ttl : Int32 = DEFAULT_TTL) : Record
      new(name, ttl, "PTR", fqdn(target))
    end

    # PTR record for an address, owner from `Unbound.reverse_name`.
    def self.ptr_for(address : String, target : String, ttl : Int32 = DEFAULT_TTL) : Record
      ptr(Unbound.reverse_name(address), target, ttl)
    end

    def self.cname(name : String, target : String, ttl : Int32 = DEFAULT_TTL) : Record
      new(name, ttl, "CNAME", fqdn(target))
    end

    def self.ns(name : String, target : String, ttl : Int32 = DEFAULT_TTL) : Record
      new(name, ttl, "NS", fqdn(target))
    end

    def self.mx(name : String, preference : Int32, exchange : String, ttl : Int32 = DEFAULT_TTL) : Record
      raise InvalidError.new("bad MX preference #{preference}") unless preference.in?(0..65535)
      new(name, ttl, "MX", "#{preference} #{fqdn(exchange)}")
    end

    # TXT record; *text* is one string or several character-strings. Quotes,
    # backslashes and non-printable bytes are escaped.
    def self.txt(name : String, text : String | Array(String), ttl : Int32 = DEFAULT_TTL) : Record
      strings = text.is_a?(String) ? [text] : text
      raise InvalidError.new("empty TXT") if strings.empty?
      rdata = strings.map do |string|
        raise InvalidError.new("TXT string over 255 bytes") if string.bytesize > 255
        %("#{escape_txt(string)}")
      end.join(' ')
      new(name, ttl, "TXT", rdata)
    end

    def self.soa(name : String, primary : String, admin : String, serial : Int64 | Int32 = 1,
                 refresh : Int32 = 3600, retry : Int32 = 900, expire : Int32 = 604800,
                 minimum : Int32 = 300, ttl : Int32 = DEFAULT_TTL) : Record
      new(name, ttl, "SOA", "#{fqdn(primary)} #{fqdn(admin)} #{serial} #{refresh} #{retry} #{expire} #{minimum}")
    end

    # Parses one line as printed by `list_local_data`:
    # `name. 3600 IN A 10.0.0.5`.
    def self.parse(line : String) : Record
      fields = line.strip.split(/\s+/, 5)
      unless fields.size == 5 && fields[2].upcase == "IN" && fields[1].to_i?
        raise InvalidError.new("not a record: #{line.inspect}")
      end
      new(fields[0], fields[1].to_i, fields[3].upcase, fields[4])
    end

    # Fully qualified, validated owner or target name (trailing dot added).
    # Accepts `_` and `*` (service labels, wildcards) beside letters,
    # digits and `-`; rejects anything that could end a config string.
    def self.fqdn(name : String) : String
      raise InvalidError.new("empty DNS name") if name.empty?
      text = name.ends_with?('.') ? name : "#{name}."
      return "." if text == "."
      unless text.matches?(/\A([A-Za-z0-9_*\-]{1,63}\.){1,127}\z/) && text.bytesize <= 254
        raise InvalidError.new("bad DNS name #{name.inspect}")
      end
      text
    end

    private def self.ip(address : String, family : Symbol) : String
      got, _ = Unbound.parse_ip(address)
      raise InvalidError.new("expected an #{family} address: #{address.inspect}") unless got == family
      address
    end

    private def self.escape_txt(string : String) : String
      String.build do |io|
        string.each_byte do |byte|
          case byte
          when '"'.ord, '\\'.ord then io << '\\' << byte.chr
          when '\''.ord          then io << "\\039" # keeps the config's single quotes safe
          when 0x20..0x7e        then io << byte.chr
          else                        io << '\\' << byte.to_s.rjust(3, '0')
          end
        end
      end
    end

    def to_s(io : IO) : Nil
      io << @name << ' ' << @ttl << " IN " << @type << ' ' << @rdata
    end

    # The owner name and type, which identify a record set.
    def key : {String, String}
      {@name.downcase, @type}
    end
  end
end
