require "system/user"
require "system/group"

module FreeBSD::Devfs
  # One devfs rule (devfs(8), devfs.rules(5)): conditions (a path pattern,
  # a device type) and actions (hide or unhide, owner, group, mode, or
  # including another ruleset).
  #
  # ```
  # FreeBSD::Devfs::Rule.new("bpf*", unhide: true)
  # FreeBSD::Devfs::Rule.new("tun*", group: "network", mode: 0o660)
  # FreeBSD::Devfs::Rule.new(type: :disk, hide: true)
  # FreeBSD::Devfs::Rule.including(4)
  # FreeBSD::Devfs::Rule.parse("add path 'pts/*' unhide").to_s # => "path pts/* unhide"
  # ```
  struct Rule
    # The cdevsw types devfs can match on (`type disk`, …).
    enum DeviceType
      Tape = 0x1
      Disk = 0x2
      Tty  = 0x4
      Mem  = 0x8
    end

    enum Visibility
      Hide
      Unhide
    end

    # The rule number within its ruleset (rules apply in ascending order);
    # 0 means "next free", the kernel numbers in steps of 100.
    getter number : UInt16
    # fnmatch(3) pattern on the device path below the mount (`"pts/*"`).
    getter pattern : String?
    getter type : DeviceType?
    getter visibility : Visibility?
    getter user : UInt32?
    getter group : UInt32?
    getter mode : UInt16?
    # The ruleset this rule includes.
    getter included : UInt16?

    def initialize(pattern : String? = nil, *, type : DeviceType? = nil, hide : Bool = false, unhide : Bool = false,
                   user : Int | String? = nil, group : Int | String? = nil, mode : Int? = nil,
                   include included : Int? = nil, number : Int = 0)
      raise ArgumentError.new("a rule cannot both hide and unhide") if hide && unhide
      @pattern = pattern
      @type = type
      @visibility = hide ? Visibility::Hide : (unhide ? Visibility::Unhide : nil)
      @user = user.try { |value| Rule.uid(value) }
      @group = group.try { |value| Rule.gid(value) }
      @mode = mode.try { |value| Rule.check(value, 0, 0o7777, "mode") }
      @included = included.try { |value| Rule.check(value, 1, UInt16::MAX, "included ruleset") }
      @number = Rule.check(number, 0, UInt16::MAX, "rule number")
      validate!
    end

    # :nodoc:
    def self.check(value : Int, min : Int, max : Int, what : String) : UInt16
      raise ArgumentError.new("#{what} must be #{min}..#{max}: #{value}") unless min <= value <= max
      value.to_u16
    end

    private def validate! : Nil
      if (text = @pattern) && (text.bytesize >= 200 || text.empty?)
        raise ArgumentError.new("devfs patterns are 1..199 bytes: #{text.inspect}")
      end
      if (text = @pattern) && text.byte_index(0_u8)
        raise ArgumentError.new("devfs pattern contains a NUL byte: #{text.inspect}")
      end
      if [@visibility, @user, @group, @mode, @included].all?(Nil)
        raise ArgumentError.new("a devfs rule needs an action (hide, unhide, user, group, mode or include)")
      end
    end

    # A rule including ruleset `ruleset`.
    def self.including(ruleset : Int) : Rule
      new(include: ruleset)
    end

    def_equals_and_hash @number, @pattern, @type, @visibility, @user, @group, @mode, @included

    # The same rule with another number.
    def with_number(number : Int) : Rule
      copy = self
      copy.number = number.to_u16
      copy
    end

    protected setter number : UInt16

    # :nodoc:
    def self.uid(value : Int | String) : UInt32
      return value.to_u32 if value.is_a?(Int)
      return value.to_u32 if value.matches?(/\A\d+\z/)
      (System::User.find_by?(name: value) || raise ArgumentError.new("no such user: #{value}")).id.to_u32
    end

    # :nodoc:
    def self.gid(value : Int | String) : UInt32
      return value.to_u32 if value.is_a?(Int)
      return value.to_u32 if value.matches?(/\A\d+\z/)
      (System::Group.find_by?(name: value) || raise ArgumentError.new("no such group: #{value}")).id.to_u32
    end

    # Parses a rule in devfs(8) syntax: `[add] [number] [path pattern]
    # [type disk|mem|tape|tty] action…` with the actions `hide`, `unhide`,
    # `user u`, `group g`, `mode m` (octal) and `include n`. Patterns may
    # be quoted; `$name` refers to a ruleset in `names`.
    def self.parse(text : String, names : Hash(String, Int32) = {} of String => Int32) : Rule
      words = Devfs.split_words(text)
      words.shift if words.first? == "add"
      number = 0
      if (first = words.first?) && first.matches?(/\A\d+\z/)
        number = first.to_i
        words.shift
      end
      words_with_values = {"path", "type", "user", "group", "mode", "include"}
      values = {} of String => String
      until words.empty?
        word = words.shift
        if word.in?("hide", "unhide")
          values[word] = ""
        elsif words_with_values.includes?(word)
          values[word] = argument(words, word, text)
        else
          raise ParseError.new("unknown devfs rule word #{word.inspect} in #{text.inspect}")
        end
      end
      type = values["type"]?.try { |name| DeviceType.parse?(name) || raise ParseError.new("unknown device type in #{text.inspect}") }
      mode = values["mode"]?.try { |bits| bits.to_i?(base: 8) || raise ParseError.new("bad mode in #{text.inspect}") }
      included = values["include"]?.try { |set| ruleset_number(set, names, text) }
      new(values["path"]?, type: type, hide: values.has_key?("hide"), unhide: values.has_key?("unhide"),
        user: values["user"]?, group: values["group"]?, mode: mode, include: included, number: number)
    rescue ex : ArgumentError
      raise ParseError.new("bad devfs rule #{text.inspect}: #{ex.message}")
    end

    private def self.argument(words : Array(String), word : String, text : String) : String
      words.shift? || raise ParseError.new("#{word} needs an argument in #{text.inspect}")
    end

    private def self.ruleset_number(value : String, names : Hash(String, Int32), text : String) : Int32
      if value.starts_with?('$')
        names[value.lchop('$')]? || raise ParseError.new("unknown ruleset #{value} in #{text.inspect}")
      else
        value.to_i? || raise ParseError.new("bad ruleset #{value.inspect} in #{text.inspect}")
      end
    end

    # devfs(8) syntax, as `devfs rule show` prints it (numbers for user and
    # group); the number is left out when it is 0.
    def to_s(io : IO) : Nil
      parts = [] of String
      parts << @number.to_s unless @number.zero?
      @pattern.try { |text| parts << "path #{text.matches?(/[\s'"]/) ? "'#{text}'" : text}" }
      @type.try { |kind| parts << "type #{kind.to_s.downcase}" }
      @visibility.try { |vis| parts << vis.to_s.downcase }
      @user.try { |uid| parts << "user #{uid}" }
      @group.try { |gid| parts << "group #{gid}" }
      @mode.try { |bits| parts << "mode #{bits.to_s(8)}" }
      @included.try { |set| parts << "include #{set}" }
      parts.join(io, ' ')
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Devfs::Rule " << self << '>'
    end

    {% if flag?(:freebsd) %}
      # :nodoc:
      def to_lib(ruleset : Int) : LibDevfs::Rule
        rule = LibDevfs::Rule.new
        rule.dr_magic = LibDevfs::DEVFS_MAGIC
        rule.dr_id = (ruleset.to_u32 << 16) | @number
        if text = @pattern
          rule.dr_icond |= LibDevfs::DRC_PATHPTRN
          text.to_slice.copy_to(rule.dr_pathptrn.to_unsafe.as(UInt8*), text.bytesize)
        end
        if kind = @type
          rule.dr_icond |= LibDevfs::DRC_DSWFLAGS
          rule.dr_dswflags = kind.value
        end
        if vis = @visibility
          rule.dr_iacts |= LibDevfs::DRA_BACTS
          rule.dr_bacts = vis.hide? ? LibDevfs::DRB_HIDE : LibDevfs::DRB_UNHIDE
        end
        @user.try { |uid| rule.dr_iacts |= LibDevfs::DRA_UID; rule.dr_uid = uid }
        @group.try { |gid| rule.dr_iacts |= LibDevfs::DRA_GID; rule.dr_gid = gid }
        @mode.try { |bits| rule.dr_iacts |= LibDevfs::DRA_MODE; rule.dr_mode = bits }
        @included.try { |set| rule.dr_iacts |= LibDevfs::DRA_INCSET; rule.dr_incset = set }
        rule
      end

      # :nodoc:
      def self.from_lib(rule : LibDevfs::Rule) : Rule
        icond = rule.dr_icond
        iacts = rule.dr_iacts
        pattern = icond & LibDevfs::DRC_PATHPTRN != 0 ? String.new(rule.dr_pathptrn.to_unsafe) : nil
        type = icond & LibDevfs::DRC_DSWFLAGS != 0 ? DeviceType.from_value?(rule.dr_dswflags) : nil
        bacts = iacts & LibDevfs::DRA_BACTS != 0 ? rule.dr_bacts : 0
        new(pattern.presence, type: type,
          hide: bacts & LibDevfs::DRB_HIDE != 0, unhide: bacts & LibDevfs::DRB_UNHIDE != 0,
          user: iacts & LibDevfs::DRA_UID != 0 ? rule.dr_uid : nil,
          group: iacts & LibDevfs::DRA_GID != 0 ? rule.dr_gid : nil,
          mode: iacts & LibDevfs::DRA_MODE != 0 ? rule.dr_mode.to_i : nil,
          include: iacts & LibDevfs::DRA_INCSET != 0 ? rule.dr_incset.to_i : nil,
          number: rule.dr_id & 0xffff)
      end
    {% end %}
  end

  # Splits a devfs(8) command line into words, honouring single and double
  # quotes (as the rc scripts' `eval` would).
  # :nodoc:
  def self.split_words(text : String) : Array(String)
    words = [] of String
    current = String::Builder.new
    in_word = false
    quote = nil
    text.each_char do |char|
      if quote
        if char == quote
          quote = nil
        else
          current << char
        end
      elsif char == '\'' || char == '"'
        quote = char
        in_word = true
      elsif char.whitespace?
        if in_word
          words << current.to_s
          current = String::Builder.new
          in_word = false
        end
      else
        current << char
        in_word = true
      end
    end
    raise ParseError.new("unterminated quote in #{text.inspect}") if quote
    words << current.to_s if in_word
    words
  end
end
