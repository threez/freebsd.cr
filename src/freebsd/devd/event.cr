module FreeBSD::Devd
  # One devd event. The kernel sends four kinds (devctl(4)):
  #
  # - notifications: `!system=IFNET subsystem=em0 type=LINK_UP`, with
  #   optional `key=value` data (`#system`, `#subsystem`, `#type`, `#data`)
  # - `+uhub0 at bus=0 … on usbus0`: a device attached (`#device`,
  #   `#parent`, its location and pnpinfo in `#data`)
  # - `-uhub0 at … on usbus0`: a device detached
  # - `? at … on pci0`: a device no driver claimed
  #
  # ```
  # event = FreeBSD::Devd::Event.parse("!system=IFNET subsystem=em0 type=LINK_UP")
  # event.notify?   # => true
  # event.system    # => "IFNET"
  # event.subsystem # => "em0"
  # event.type      # => "LINK_UP"
  # ```
  struct Event
    enum Kind
      Notify
      Attach
      Detach
      Nomatch
    end

    getter kind : Kind
    # The notification's `system` (`"IFNET"`, `"ZFS"`, `"RCTL"`, …); for
    # device events `"device"`.
    getter system : String
    # The notification's `subsystem` (an interface name, `"rule"`, …); for
    # device events the device (`"uhub0"`, `""` for nomatch).
    getter subsystem : String
    # The notification's `type` (`"LINK_UP"`, `"ATTACH"`, …); for device
    # events `"ATTACH"`, `"DETACH"` or `"NOMATCH"`, as devd's
    # `notify`-style rules see them.
    getter type : String
    # The other `key=value` pairs: a notification's data, a device's
    # location and pnpinfo. Quoted values are unquoted.
    getter data : Hash(String, String)
    # Words without `=` in the data, in order.
    getter words : Array(String)
    # The parent device of a device event (`"usbus0"`).
    getter parent : String?
    # The line as devd sent it, without the newline.
    getter raw : String

    def initialize(@kind : Kind, @system : String, @subsystem : String, @type : String,
                   @data : Hash(String, String), @words : Array(String), @parent : String?, @raw : String)
    end

    # Parses one line of devd's socket. Raises `ParseError` for anything
    # else.
    def self.parse(line : String) : Event
      raw = line.chomp
      raise ParseError.new("empty devd event") if raw.empty?
      case raw[0]
      when '!' then parse_notify(raw)
      when '+' then parse_device(raw, Kind::Attach, "ATTACH")
      when '-' then parse_device(raw, Kind::Detach, "DETACH")
      when '?' then parse_device(raw, Kind::Nomatch, "NOMATCH")
      else          raise ParseError.new("not a devd event: #{raw.inspect}")
      end
    end

    private def self.parse_notify(raw : String) : Event
      data, words = Event.pairs(raw[1..])
      system = data.delete("system") || raise ParseError.new("devd notification without system=: #{raw.inspect}")
      subsystem = data.delete("subsystem") || ""
      type = data.delete("type") || ""
      new(Kind::Notify, system, subsystem, type, data, words, nil, raw)
    end

    # `${type}${device} at ${location} ${pnpinfo} on ${parent}`
    private def self.parse_device(raw : String, kind : Kind, type : String) : Event
      body = raw[1..]
      device, at, rest = body.partition(" at ")
      if at.empty?
        # "? at …" leaves an empty device; "+foo0" may lack details.
        stripped = body.lstrip
        device, rest = stripped.starts_with?("at ") ? {"", stripped[3..]} : {body, ""}
      end
      parent = nil
      if index = rest.rindex(" on ")
        parent = rest[(index + 4)..].strip
        rest = rest[0, index]
      elsif rest.starts_with?("on ")
        parent = rest[3..].strip
        rest = ""
      end
      data, words = Event.pairs(rest)
      new(kind, "device", device.strip, type, data, words, parent, raw)
    end

    # :nodoc:
    # Splits `a=1 b="x y" c` into pairs and words (first duplicate key wins); `\"` and `\\` escape
    # inside quotes.
    def self.pairs(text : String) : {Hash(String, String), Array(String)}
      data = {} of String => String
      words = [] of String
      tokens = Tokenizer.new(text)
      while token = tokens.next
        key, equals, value = token.partition('=')
        if equals.empty? || key.empty?
          words << token
        else
          # The first occurrence wins: the kernel writes system, subsystem
          # and type before any text that a device or interface name could
          # carry, so a later duplicate (an injected `type=`) must not
          # replace them.
          data[key] = value unless data.has_key?(key)
        end
      end
      {data, words}
    end

    # Whitespace-separated tokens; `"…"` quotes, `\"` and `\\` escape.
    private class Tokenizer
      def initialize(text : String)
        @reader = Char::Reader.new(text)
      end

      def next : String?
        while @reader.has_next? && @reader.current_char.ascii_whitespace?
          @reader.next_char
        end
        return unless @reader.has_next?
        String.build do |io|
          while @reader.has_next? && !@reader.current_char.ascii_whitespace?
            if @reader.current_char == '"'
              quoted(io)
            else
              io << @reader.current_char
              @reader.next_char
            end
          end
        end
      end

      private def quoted(io : IO) : Nil
        @reader.next_char
        while @reader.has_next? && @reader.current_char != '"'
          @reader.next_char if @reader.current_char == '\\' && @reader.peek_next_char.in?('"', '\\')
          io << @reader.current_char
          @reader.next_char
        end
        @reader.next_char if @reader.has_next?
      end
    end

    def notify? : Bool
      @kind.notify?
    end

    def attach? : Bool
      @kind.attach?
    end

    def detach? : Bool
      @kind.detach?
    end

    def nomatch? : Bool
      @kind.nomatch?
    end

    # The device of an attach / detach / nomatch event (nil for
    # notifications and for nomatch).
    def device : String?
      return if notify? || @subsystem.empty?
      @subsystem
    end

    def [](key : String) : String
      @data[key]
    end

    def []?(key : String) : String?
      @data[key]?
    end

    # True when every given filter equals this event's field. Each filter
    # is a `String` or a `Regex`; nil matches anything.
    def matches?(system : String | Regex? = nil, subsystem : String | Regex? = nil, type : String | Regex? = nil) : Bool
      Event.match?(system, @system) && Event.match?(subsystem, @subsystem) && Event.match?(type, @type)
    end

    # :nodoc:
    def self.match?(filter : String | Regex?, value : String) : Bool
      case filter
      when Nil    then true
      when String then filter == value
      else             filter.matches?(value)
      end
    end

    def to_s(io : IO) : Nil
      io << @raw
    end
  end
end
