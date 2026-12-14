module FreeBSD::MAC
  # mac_do(4): which credential changes unprivileged users may make
  # through mdo(1), as rules like `uid=1001>uid=0` (`security.mac.do.rules`
  # for the current jail, `mac.do.rules` for others).
  #
  # ```
  # FreeBSD::MAC::Do.rules = FreeBSD::MAC::Do.build do
  #   allow uid: 1001, to: "uid=0" # user 1001 may become root
  #   allow gid: "wheel", to: ["uid=0", "gid=*", "+gid=*"]
  # end
  # FreeBSD::MAC::Do.rules.map(&.to_s) # => ["uid=1001>uid=0", "gid=0>uid=0,gid=*,+gid=*"]
  # ```
  #
  # Jail specs take `mac_do "uid=1001>uid=0"` (see `FreeBSD::Jail::Spec`).
  module Do
    RULES_SYSCTL = "security.mac.do.rules"

    enum IdType
      Uid
      Gid
    end

    # One target clause of a rule's `to` part: `any`, or a type with an id
    # (`:any` for `*`, `:current` for `.`) and, for groups, a flag: `'+'`
    # (allowed as supplementary group), `'!'` (mandatory) or `'-'`
    # (forbidden).
    record Target, type : IdType?, id : UInt32 | Symbol, flag : Char? = nil do
      ANY = new(nil, :any)

      def self.parse(target : Target) : Target
        target
      end

      def self.parse(text : String) : Target
        text = text.strip
        return ANY if text == "any"
        flag = text[0]?.try { |char| char.in?('+', '!', '-') ? char : nil }
        body = flag ? text[1..] : text
        type_text, equals, id_text = body.partition('=')
        fail(text, "expected [flag]type=id") if equals.empty?
        fail(text, "no space is allowed after the flag") if flag && body[0]?.try(&.whitespace?)
        type = IdType.parse?(type_text.strip) || fail(text, "type must be uid or gid")
        id = parse_id(text, id_text.strip)
        check_flag(text, flag, type, id) if flag
        new(type, id, flag)
      end

      private def self.parse_id(text : String, id : String) : UInt32 | Symbol
        case id
        when "*", "any" then :any
        when "."        then :current
        else                 Do.number(id) || fail(text, "invalid id #{id.inspect}")
        end
      end

      private def self.check_flag(text : String, flag : Char, type : IdType, id : UInt32 | Symbol) : Nil
        fail(text, "flags are only allowed for gid") if type.uid?
        fail(text, "with * or any, only the + flag is allowed") if id == :any && flag != '+'
      end

      private def self.fail(text : String, message : String) : NoReturn
        raise InvalidError.new("mac_do", "invalid target #{text.inspect}: #{message}")
      end

      # The `any` clause (any credentials).
      def any_credentials? : Bool
        type.nil?
      end

      def to_s(io : IO) : Nil
        return io << "any" if any_credentials?
        io << flag if flag
        io << type.to_s.downcase << '='
        case id
        when :any     then io << '*'
        when :current then io << '.'
        else               io << id
        end
      end

      def inspect(io : IO) : Nil
        io << "#<Target " << self << '>'
      end
    end

    # `from>to`: a process whose real uid (or a group) matches `from` may
    # switch to the credentials `to` allows.
    record Rule, from_type : IdType, from_id : UInt32, targets : Array(Target) do
      def self.parse(rule : Rule) : Rule
        rule
      end

      def self.parse(text : String) : Rule
        from, arrow, to = text.strip.partition('>')
        fail(text, "expected from>to") if arrow.empty?
        type_text, equals, id_text = from.partition('=')
        fail(text, "from must be uid=<id> or gid=<id>") if equals.empty?
        type = IdType.parse?(type_text.strip) || fail(text, "from must be uid=<id> or gid=<id>")
        id = Do.number(id_text.strip) || fail(text, "invalid id #{id_text.strip.inspect}")
        clauses = to.split(',')
        fail(text, "the to part needs at least one target") if to.strip.empty?
        targets = clauses.map { |clause| Target.parse(clause) }
        targets.each_with_index do |target, index|
          fail(text, "#{target} appears twice") if targets.index(target) != index
        end
        new(type, id, targets)
      end

      private def self.fail(text : String, message : String) : NoReturn
        raise InvalidError.new("mac_do", "invalid mac_do rule #{text.inspect}: #{message}")
      end

      def to_s(io : IO) : Nil
        io << from_type.to_s.downcase << '=' << from_id << '>'
        targets.join(io, ',')
      end

      def inspect(io : IO) : Nil
        io << "#<MAC::Do::Rule " << self << '>'
      end
    end

    # The DSL of `Do.build`.
    class Builder
      getter rules = [] of Rule

      # A rule for a user (`uid:`, an id or name) or group (`gid:`): `to`
      # lists target clauses (`"uid=0"`, `"gid=*"`, `"+gid=."`, `:any`,
      # `Target`s) or is one string with commas.
      def allow(*, uid : Int | String? = nil, gid : Int | String? = nil,
                to : String | Symbol | Target | Enumerable(String | Symbol | Target)) : Nil
        from = if uid && gid.nil?
                 "uid=#{PortACL.uid(uid)}"
               elsif gid && uid.nil?
                 "gid=#{PortACL.gid(gid)}"
               else
                 raise InvalidError.new("mac_do", "allow needs exactly one of uid: and gid:")
               end
        list = to.is_a?(Enumerable) && !to.is_a?(String) ? to.to_a : [to]
        @rules << Rule.parse("#{from}>#{list.map { |target| target.is_a?(Symbol) ? target.to_s : target.to_s }.join(',')}")
      end
    end

    def self.build(&) : Array(Rule)
      builder = Builder.new
      with builder yield builder
      builder.rules
    end

    # Parses a rule list (rules separated by `;`).
    def self.parse(text : String) : Array(Rule)
      text.split(';').map(&.strip).reject(&.empty?).map { |rule| Rule.parse(rule) }
    end

    def self.format(rules : Enumerable(Rule | String)) : String
      rules.map { |rule| Rule.parse(rule).to_s }.join(';')
    end

    # The rules of the current jail (`security.mac.do.rules`).
    def self.rules : Array(Rule)
      parse(MAC.sysctl_string(RULES_SYSCTL))
    end

    # Replaces the current jail's rules; an empty list disables mac_do.
    def self.rules=(rules : Enumerable(Rule | String) | String) : Nil
      text = rules.is_a?(String) ? format(parse(rules)) : format(rules)
      MAC.sysctl_set_string(RULES_SYSCTL, text)
    end

    def self.clear : Nil
      MAC.sysctl_set_string(RULES_SYSCTL, "")
    end

    def self.enabled? : Bool
      MAC.sysctl_int("security.mac.do.enabled") != 0
    end

    def self.enabled=(value : Bool) : Bool
      MAC.sysctl_set_int("security.mac.do.enabled", value ? 1 : 0)
      value
    end

    # Log rules the kernel refuses (`print_parse_error`).
    def self.print_parse_error? : Bool
      MAC.sysctl_int("security.mac.do.print_parse_error") != 0
    end

    def self.print_parse_error=(value : Bool) : Bool
      MAC.sysctl_set_int("security.mac.do.print_parse_error", value ? 1 : 0)
      value
    end

    # :nodoc:
    # A numeric id; negative ones wrap like uid_t (`-1` is 4294967295).
    def self.number(text : String) : UInt32?
      value = text.to_i64? || return
      return unless Int32::MIN <= value <= UInt32::MAX
      value.to_u32!
    end
  end
end
