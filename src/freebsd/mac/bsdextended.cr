module FreeBSD::MAC
  # mac_bsdextended(4): a file system firewall by user and group, what
  # ugidfw(8) manages. Rules are numbered; the first (or every, without
  # `first_match`) matching rule limits the access a subject gets to an
  # object. Rules are parsed and printed by libugidfw, so the text form is
  # exactly ugidfw's.
  #
  # ```
  # rule = FreeBSD::MAC::BSDExtended::Rule.build do
  #   subject uid: 1001..1999, negate: [:uid] # "subject ! uid 1001:1999"
  #   object uid: 0, filesys: "/", type: [:regular, :directory]
  #   mode :read, :stat, :exec
  # end
  # number = FreeBSD::MAC::BSDExtended.add(rule)
  # FreeBSD::MAC::BSDExtended.rules # => [#<Entry 0 subject ! uid 1001:1999 object uid root …>]
  # FreeBSD::MAC::BSDExtended.delete(number)
  # ```
  module BSDExtended
    # The access a matching rule leaves (`mode arswxn`).
    @[Flags]
    enum Mode : UInt16
      Exec   = 0o000100
      Write  = 0o000200
      Read   = 0o000400
      Admin  = 0o010000
      Stat   = 0o020000
      Append = 0o040000
    end

    # Object types (`type ardbclsp`).
    @[Flags]
    enum ObjectType : Int32
      Regular   = 0x01
      Directory = 0x02
      Block     = 0x04
      Character = 0x08
      Link      = 0x10
      Socket    = 0x20
      Fifo      = 0x40
    end

    # A uid or gid range of a condition; `negated` for `! uid …`.
    record IdRange, min : UInt32, max : UInt32, negated : Bool = false do
      def to_s(io : IO) : Nil
        io << '!' << ' ' if negated
        io << min
        io << ':' << max unless min == max
      end
    end

    # A condition's value and whether it is negated (`!`).
    record Condition(T), value : T, negated : Bool = false

    private SUBJECT_UID    = 0x01
    private SUBJECT_GID    = 0x02
    private SUBJECT_PRISON = 0x04
    private OBJECT_UID     = 0x01
    private OBJECT_GID     = 0x02
    private OBJECT_FSID    = 0x04
    private OBJECT_SUID    = 0x08
    private OBJECT_SGID    = 0x10
    private OBJECT_UID_SUB = 0x20
    private OBJECT_GID_SUB = 0x40
    private OBJECT_TYPE    = 0x80
    private ERRLEN         = 1024

    # One mac_bsdextended rule (`struct mac_bsdextended_rule`).
    struct Rule
      getter raw : LibUgidfw::Rule

      def initialize(@raw : LibUgidfw::Rule)
      end

      def self.parse(rule : Rule) : Rule
        rule
      end

      # A rule in ugidfw(8) syntax: `"subject uid 1001 object uid 0 mode
      # rx"` (with or without a leading `add`). User and group names and
      # file systems (`filesys /usr`) are looked up now.
      def self.parse(text : String) : Rule
        {% if flag?(:freebsd) %}
          text = text.strip.lchop("add").strip
          raw = LibUgidfw::Rule.new
          error = Bytes.new(ERRLEN)
          if LibUgidfw.bsde_parse_rule_string(text, pointerof(raw), error.size, error.to_unsafe.as(LibC::Char*)) != 0
            raise InvalidError.new("bsde_parse_rule_string", "invalid ugidfw rule #{text.inspect}: #{String.new(error.to_unsafe)}")
          end
          new(raw)
        {% else %}
          raise UnsupportedPlatformError.new
        {% end %}
      end

      # Builds a rule with the DSL of `RuleBuilder`.
      def self.build(&) : Rule
        builder = RuleBuilder.new
        with builder yield builder
        parse(builder.to_s)
      end

      # The subject's uid range (`uid 1001:1999`).
      def subject_uid : IdRange?
        subject = @raw.subject
        return unless subject.flags & SUBJECT_UID != 0
        IdRange.new(subject.uid_min, subject.uid_max, subject.neg & SUBJECT_UID != 0)
      end

      def subject_gid : IdRange?
        subject = @raw.subject
        return unless subject.flags & SUBJECT_GID != 0
        IdRange.new(subject.gid_min, subject.gid_max, subject.neg & SUBJECT_GID != 0)
      end

      # The jail the subject must be in (`jailid 3`).
      def subject_jail : Condition(Int32)?
        subject = @raw.subject
        return unless subject.flags & SUBJECT_PRISON != 0
        Condition.new(subject.prison, subject.neg & SUBJECT_PRISON != 0)
      end

      def object_uid : IdRange?
        object = @raw.object
        return unless object.flags & OBJECT_UID != 0
        IdRange.new(object.uid_min, object.uid_max, object.neg & OBJECT_UID != 0)
      end

      def object_gid : IdRange?
        object = @raw.object
        return unless object.flags & OBJECT_GID != 0
        IdRange.new(object.gid_min, object.gid_max, object.neg & OBJECT_GID != 0)
      end

      # The file system id of `filesys path`.
      def object_fsid : Condition({Int32, Int32})?
        object = @raw.object
        return unless object.flags & OBJECT_FSID != 0
        Condition.new({object.fsid[0], object.fsid[1]}, object.neg & OBJECT_FSID != 0)
      end

      # `true` for `suid`, `false` for `! suid`, nil when not matched.
      def suid : Bool?
        object_flag(OBJECT_SUID)
      end

      def sgid : Bool?
        object_flag(OBJECT_SGID)
      end

      # `true` for `uid_of_subject` (the object is owned by the subject).
      def uid_of_subject : Bool?
        object_flag(OBJECT_UID_SUB)
      end

      def gid_of_subject : Bool?
        object_flag(OBJECT_GID_SUB)
      end

      def object_type : Condition(ObjectType)?
        object = @raw.object
        return unless object.flags & OBJECT_TYPE != 0
        Condition.new(ObjectType.new(object.type), object.neg & OBJECT_TYPE != 0)
      end

      def mode : Mode
        Mode.new(@raw.mode)
      end

      private def object_flag(bit : Int32) : Bool?
        object = @raw.object
        return unless object.flags & bit != 0
        object.neg & bit == 0
      end

      # :nodoc:
      def fields
        subject = @raw.subject
        object = @raw.object
        {subject.flags, subject.neg, subject.uid_min, subject.uid_max, subject.gid_min, subject.gid_max, subject.prison,
         object.flags, object.neg, object.uid_min, object.uid_max, object.gid_min, object.gid_max,
         object.fsid[0], object.fsid[1], object.type, @raw.mode}
      end

      def ==(other : Rule) : Bool
        fields == other.fields
      end

      def hash(hasher)
        fields.hash(hasher)
      end

      # The rule in ugidfw(8) syntax (names for known users and groups).
      def to_s(io : IO) : Nil
        {% if flag?(:freebsd) %}
          raw = @raw
          buffer = Bytes.new(4096)
          LibUgidfw.bsde_rule_to_string(pointerof(raw), buffer.to_unsafe.as(LibC::Char*), buffer.size)
          io << String.new(buffer.to_unsafe).strip
        {% else %}
          io << "(mac_bsdextended rule)"
        {% end %}
      end

      def inspect(io : IO) : Nil
        io << "#<BSDExtended::Rule " << self << '>'
      end
    end

    # A rule in the kernel's list, with its number.
    record Entry, number : Int32, rule : Rule do
      def to_s(io : IO) : Nil
        io << number << ' ' << rule
      end

      def inspect(io : IO) : Nil
        io << "#<Entry " << self << '>'
      end
    end

    # The DSL of `Rule.build`, `BSDExtended.add` and `.set`; produces
    # ugidfw(8) text. `negate:` lists conditions prefixed with `!`, `not:
    # true` negates the whole subject or object.
    class RuleBuilder
      @subject = [] of String
      @object = [] of String
      @mode : String? = nil

      # `uid` / `gid`: an id, a name or a range (`1000..1999`); `jail`: a jid.
      def subject(*, uid : Int | String | Range(Int32, Int32)? = nil, gid : Int | String | Range(Int32, Int32)? = nil,
                  jail : Int? = nil, negate : Enumerable(Symbol) = [] of Symbol, not : Bool = false) : Nil
        check_negate(negate, %i[uid gid jail])
        @subject << "not" if not
        id_condition(@subject, "uid", uid, negate.includes?(:uid))
        id_condition(@subject, "gid", gid, negate.includes?(:gid))
        id_condition(@subject, "jailid", jail, negate.includes?(:jail))
      end

      # `suid` / `sgid` / `uid_of_subject` / `gid_of_subject`: `true` to
      # require it, `false` to require its absence (`! suid`); `type`:
      # `ObjectType`s, symbols (`:regular`, `:directory`, …) or ugidfw
      # letters (`"rd"`); `filesys`: a mount point.
      def object(*, uid : Int | String | Range(Int32, Int32)? = nil, gid : Int | String | Range(Int32, Int32)? = nil,
                 filesys : String | Path? = nil, suid : Bool? = nil, sgid : Bool? = nil,
                 uid_of_subject : Bool? = nil, gid_of_subject : Bool? = nil,
                 type : ObjectType | Enumerable(Symbol) | String? = nil,
                 negate : Enumerable(Symbol) = [] of Symbol, not : Bool = false) : Nil
        check_negate(negate, %i[uid gid filesys type])
        @object << "not" if not
        id_condition(@object, "uid", uid, negate.includes?(:uid))
        id_condition(@object, "gid", gid, negate.includes?(:gid))
        id_condition(@object, "filesys", filesys, negate.includes?(:filesys))
        {"suid" => suid, "sgid" => sgid, "uid_of_subject" => uid_of_subject, "gid_of_subject" => gid_of_subject}.each do |word, value|
          @object << (value ? word : "! #{word}") unless value.nil?
        end
        id_condition(@object, "type", type.try { |value| BSDExtended.type_letters(value) }, negate.includes?(:type))
      end

      # The access left to matching subjects: `Mode` flags, symbols
      # (`:read`, `:write`, `:exec`, `:stat`, `:admin`, `:append`;
      # `:none`) or ugidfw letters (`"rsx"`, `"n"`).
      def mode(*modes : Mode | Symbol) : Nil
        @mode = BSDExtended.mode_letters(modes.to_a)
      end

      def mode(letters : String) : Nil
        unless letters.matches?(MODE_LETTERS_PATTERN)
          raise InvalidError.new("ugidfw", "mode letters are [arswxn]: #{letters.inspect}")
        end
        @mode = letters
      end

      def to_s(io : IO) : Nil
        io << "subject"
        @subject.each { |part| io << ' ' << part }
        io << " object"
        @object.each { |part| io << ' ' << part }
        io << " mode " << (@mode || raise InvalidError.new("ugidfw", "a rule needs a mode (mode :none to deny everything)"))
      end

      private def id_condition(parts : Array(String), word : String, value, negated : Bool) : Nil
        return if value.nil?
        text = value.is_a?(Range) ? "#{value.begin}:#{value.exclusive? ? value.end - 1 : value.end}" : value.to_s
        # One token from a fixed alphabet: a tab, newline or extra word would
        # add clauses to the rule text handed to libugidfw.
        unless text.matches?(VALUE_PATTERN)
          raise InvalidError.new("ugidfw", "#{word} must be one word of letters, digits and _ : . / -: #{text.inspect}")
        end
        parts << (negated ? "! #{word} #{text}" : "#{word} #{text}")
      end

      private def check_negate(negate : Enumerable(Symbol), allowed : Array(Symbol)) : Nil
        negate.each do |name|
          raise InvalidError.new("ugidfw", "cannot negate #{name.inspect} here (#{allowed.join(", ")})") unless allowed.includes?(name)
        end
      end
    end

    private MODE_LETTERS_PATTERN = /\A[arswxn]+\z/
    private TYPE_LETTERS_PATTERN = /\A[ardbclsp]+\z/
    private VALUE_PATTERN        = /\A[A-Za-z0-9_:.\/\-]+\z/
    private MODE_LETTERS         = {Mode::Admin => 'a', Mode::Read => 'r', Mode::Stat => 's', Mode::Write => 'w', Mode::Exec => 'x'}
    private TYPE_LETTERS         = {ObjectType::Regular => 'r', ObjectType::Directory => 'd', ObjectType::Block => 'b',
                                    ObjectType::Character => 'c', ObjectType::Link => 'l', ObjectType::Socket => 's',
                                    ObjectType::Fifo => 'p'}

    # :nodoc:
    def self.mode_letters(modes : Array(Mode | Symbol)) : String
      mode = Mode::None
      modes.each do |value|
        next if value == :none
        mode |= value.is_a?(Mode) ? value : (Mode.parse?(value.to_s) || raise InvalidError.new("ugidfw", "unknown mode #{value.inspect}"))
      end
      letters = MODE_LETTERS.compact_map { |flag, letter| letter if mode.includes?(flag) }.join
      letters.empty? ? "n" : letters
    end

    # :nodoc:
    def self.type_letters(value : ObjectType | Enumerable(Symbol) | String) : String
      if value.is_a?(String)
        raise InvalidError.new("ugidfw", "type letters are [ardbclsp]: #{value.inspect}") unless value.matches?(TYPE_LETTERS_PATTERN)
        return value
      end
      type = value.is_a?(ObjectType) ? value : value.reduce(ObjectType::None) do |all, name|
        all | (ObjectType.parse?(name.to_s) || raise InvalidError.new("ugidfw", "unknown object type #{name.inspect}"))
      end
      return "a" if type == ObjectType::All
      TYPE_LETTERS.compact_map { |flag, letter| letter if type.includes?(flag) }.join
    end

    # --- the kernel's rule list ----------------------------------------------

    # The rules in the kernel, by number.
    def self.rules : Array(Entry)
      (0...slots).compact_map { |number| rule?(number).try { |rule| Entry.new(number, rule) } }
    end

    # The rule with that number, or nil for an empty slot.
    def self.rule?(number : Int) : Rule?
      {% if flag?(:freebsd) %}
        raw = LibUgidfw::Rule.new
        error = Bytes.new(ERRLEN)
        Errno.value = Errno::NONE
        result = LibUgidfw.bsde_get_rule(number.to_i32, pointerof(raw), error.size, error.to_unsafe.as(LibC::Char*))
        return Rule.new(raw) if result == 0
        return if result == -2 || Errno.value.enoent? # an empty slot
        fail("bsde_get_rule", error)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Adds a rule in the first free slot and returns its number
    # (`ugidfw add`).
    def self.add(rule : Rule | String) : Int32
      {% if flag?(:freebsd) %}
        raw = Rule.parse(rule).raw
        number = 0
        error = Bytes.new(ERRLEN)
        if LibUgidfw.bsde_add_rule(pointerof(number), pointerof(raw), error.size, error.to_unsafe.as(LibC::Char*)) != 0
          fail("bsde_add_rule", error)
        end
        number
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def self.add(&) : Int32
      builder = RuleBuilder.new
      with builder yield builder
      add(builder.to_s)
    end

    # Sets the rule with that number, adding or replacing it (`ugidfw set`).
    def self.set(number : Int, rule : Rule | String) : Nil
      {% if flag?(:freebsd) %}
        raise InvalidError.new("bsde_set_rule", "invalid rule number #{number}") if number < 0
        raw = Rule.parse(rule).raw
        error = Bytes.new(ERRLEN)
        if LibUgidfw.bsde_set_rule(number.to_i32, pointerof(raw), error.size, error.to_unsafe.as(LibC::Char*)) != 0
          fail("bsde_set_rule", error)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def self.set(number : Int, &) : Nil
      builder = RuleBuilder.new
      with builder yield builder
      set(number, builder.to_s)
    end

    # Removes the rule with that number (`ugidfw remove`).
    def self.delete(number : Int) : Nil
      {% if flag?(:freebsd) %}
        error = Bytes.new(ERRLEN)
        if LibUgidfw.bsde_delete_rule(number.to_i32, error.size, error.to_unsafe.as(LibC::Char*)) != 0
          fail("bsde_delete_rule", error)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Removes every rule.
    def self.clear : Nil
      rules.each { |entry| delete(entry.number) }
    end

    # The number of rules in the kernel.
    def self.count : Int32
      MAC.sysctl_int("security.mac.bsdextended.rule_count").to_i32
    end

    # One more than the highest rule number in use.
    def self.slots : Int32
      MAC.sysctl_int("security.mac.bsdextended.rule_slots").to_i32
    end

    # Whether the policy is enforced (`security.mac.bsdextended.enabled`).
    def self.enabled? : Bool
      MAC.sysctl_int("security.mac.bsdextended.enabled") != 0
    end

    def self.enabled=(value : Bool) : Bool
      MAC.sysctl_set_int("security.mac.bsdextended.enabled", value ? 1 : 0)
      value
    end

    # Only the first matching rule applies (`firstmatch_enabled`); otherwise
    # every matching rule does.
    def self.first_match? : Bool
      MAC.sysctl_int("security.mac.bsdextended.firstmatch_enabled") != 0
    end

    def self.first_match=(value : Bool) : Bool
      MAC.sysctl_set_int("security.mac.bsdextended.firstmatch_enabled", value ? 1 : 0)
      value
    end

    # Logs denied accesses to syslog (`security.mac.bsdextended.logging`).
    def self.logging? : Bool
      MAC.sysctl_int("security.mac.bsdextended.logging") != 0
    end

    def self.logging=(value : Bool) : Bool
      MAC.sysctl_set_int("security.mac.bsdextended.logging", value ? 1 : 0)
      value
    end

    private def self.fail(op : String, error : Bytes) : NoReturn
      errno = Errno.value
      text = String.new(error.to_unsafe)
      text = errno.message if text.empty?
      errno = Errno::ENOENT if !MAC.loaded?(:bsdextended) && errno.none?
      raise Error.build(op, "#{op}: #{text}", errno.none? ? nil : errno)
    end
  end
end
