module FreeBSD::Rctl
  # The filter matching every rule.
  ALL = "::"

  # True when the kernel accounts resources (`kern.racct.enable=1`, a
  # boot-time tunable). Without it every rctl call raises `NotEnabledError`.
  def self.enabled? : Bool
    {% if flag?(:freebsd) %}
      value = 0
      size = LibC::SizeT.new(sizeof(Int32))
      LibC.sysctlbyname("kern.racct.enable", pointerof(value).as(Void*), pointerof(size), nil, 0) == 0 && value != 0
    {% else %}
      false
    {% end %}
  end

  # The resources `subject` uses right now (`rctl -u`), in each resource's
  # unit. Resources this binding does not know are left out.
  #
  # ```
  # FreeBSD::Rctl.usage(FreeBSD::Rctl.process)[:openfiles] # => 7
  # ```
  def self.usage(subject : Subject) : Hash(Resource, Int64)
    parse_usage(call(:get_racct, subject.to_s))
  end

  # The rules matching `filter` (rctl(8) syntax with full names: `"::"` is
  # every rule, `"jail:web"` every rule for jail web, `"::memoryuse"` every
  # memoryuse rule).
  def self.rules(filter : String = ALL) : Array(Rule)
    parse_rules(call(:get_rules, filter))
  end

  # The rules for `subject`, optionally only those for `resource`.
  def self.rules(subject : Subject, resource : Resource? = nil) : Array(Rule)
    rules(filter(subject, resource))
  end

  # Every rule that applies to process `pid`, including its user's, login
  # class's and jail's (`rctl -l`).
  def self.limits(pid : Int = ::Process.pid) : Array(Rule)
    parse_rules(call(:get_limits, "process:#{pid}"))
  end

  # Adds a rule to the database.
  def self.add(rule : Rule) : Rule
    call(:add_rule, rule.to_s)
    rule
  end

  # :ditto:
  def self.add(rule : String) : Rule
    add(Rule.parse(rule))
  end

  # :ditto:
  def self.add(subject : Subject, resource : Resource, amount : Int | String | Time::Span,
               action : Action | Symbol | Signal = Action::DENY, per : Subject::Kind? = nil) : Rule
    add(Rule.new(subject, resource, amount, action, per))
  end

  # Adds several rules; if one fails, the ones already added are removed and
  # the error is raised.
  def self.add(rules : Enumerable(Rule)) : Array(Rule)
    added = [] of Rule
    rules.each do |rule|
      add(rule)
      added << rule
    end
    added
  rescue ex
    added.try &.reverse_each { |rule| remove(rule) rescue nil }
    raise ex
  end

  # Adds the rules declared in the block for `subject` (see `Limits`).
  def self.limit(subject : Subject, &) : Array(Rule)
    limits = Limits.new
    with limits yield limits
    add(limits.rules_for(subject))
  end

  # Removes every rule matching `filter` (see `.rules`).
  def self.remove(filter : String) : Nil
    call(:remove_rule, filter)
  end

  # Removes exactly this rule.
  def self.remove(rule : Rule) : Nil
    remove(rule.to_s)
  end

  # Removes the rules for `subject`, optionally only those for `resource`.
  def self.remove(subject : Subject, resource : Resource? = nil) : Nil
    remove(filter(subject, resource))
  end

  # The filter for `subject`'s rules (for `resource` only, if given).
  def self.filter(subject : Subject, resource : Resource? = nil) : String
    resource ? "#{subject}:#{resource.kernel_name}" : subject.to_s
  end

  # Parses the kernel's usage answer, `"cputime=0,datasize=4096,..."`.
  def self.parse_usage(text : String) : Hash(Resource, Int64)
    usage = {} of Resource => Int64
    text.split(',', remove_empty: true).each do |pair|
      name, eq, value = pair.partition('=')
      raise ParseError.new("not an rctl usage entry: #{pair.inspect}") if eq.empty?
      next unless resource = Resource.from_kernel?(name)
      usage[resource] = value.to_i64? || raise ParseError.new("not an rctl usage entry: #{pair.inspect}")
    end
    usage
  end

  # Parses the kernel's comma-separated rule list.
  def self.parse_rules(text : String) : Array(Rule)
    text.split(',', remove_empty: true).map { |rule| Rule.parse(rule) }
  end

  INITIAL_BUFFER = 4096
  MAX_BUFFER     = 16 * 1024 * 1024

  # Sends `input` to one of the rctl(2) calls and returns its answer,
  # growing the output buffer while the kernel says ERANGE.
  private def self.call(op : Symbol, input : String) : String
    {% if flag?(:freebsd) %}
      size = op.in?(:add_rule, :remove_rule) ? 0 : INITIAL_BUFFER
      loop do
        buffer = Bytes.new(size + 1)
        result = case op
                 when :get_racct   then LibRctl.rctl_get_racct(input, input.bytesize + 1, buffer, size)
                 when :get_rules   then LibRctl.rctl_get_rules(input, input.bytesize + 1, buffer, size)
                 when :get_limits  then LibRctl.rctl_get_limits(input, input.bytesize + 1, buffer, size)
                 when :add_rule    then LibRctl.rctl_add_rule(input, input.bytesize + 1, Pointer(UInt8).null, 0)
                 when :remove_rule then LibRctl.rctl_remove_rule(input, input.bytesize + 1, Pointer(UInt8).null, 0)
                 else                   raise ArgumentError.new("unknown rctl call #{op}")
                 end
        return String.new(buffer.to_unsafe) if result == 0
        errno = Errno.value
        if errno.erange? && size > 0 && size < MAX_BUFFER
          size *= 4
          next
        end
        raise Error.from_errno("rctl_#{op}", input, errno)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
