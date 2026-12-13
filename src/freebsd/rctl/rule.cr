module FreeBSD::Rctl
  # A resource limit without its subject: what `Limits` collects and what a
  # jail spec's `limit` directive stores until the jail has a name.
  record Limit, resource : Resource, amount : Int64, action : Action = Action::DENY,
    per : Subject::Kind? = nil do
    # The rule that applies this limit to `subject`.
    def for(subject : Subject) : Rule
      Rule.new(subject, resource, amount, action, per)
    end
  end

  # One rule of the resource limits database, in rctl(8) form
  # `subject:subject-id:resource:action=amount[/per]`:
  #
  # ```
  # rule = FreeBSD::Rctl::Rule.parse("user:1001:maxproc:deny=100/process")
  # rule.subject  # => user:1001
  # rule.resource # => FreeBSD::Rctl::Resource::Maxproc
  # rule.action   # => deny
  # rule.amount   # => 100
  # rule.per      # => FreeBSD::Rctl::Subject::Kind::Process
  # rule.to_s     # => "user:1001:maxproc:deny=100/process"
  # ```
  struct Rule
    getter subject : Subject
    getter resource : Resource
    getter action : Action
    # In the resource's unit: bytes, seconds, percent or a count.
    getter amount : Int64
    # Whom the amount is counted for, when that is not the subject itself:
    # `user:1001:maxproc:deny=10/process` limits every process of user 1001
    # to 10 children, not the user to 10 processes.
    getter per : Subject::Kind?

    def initialize(@subject : Subject, @resource : Resource, amount : Int | String | Time::Span,
                   action : Action | Symbol | Signal = Action::DENY, per : Subject::Kind? = nil)
      @amount = Rctl.amount(amount)
      @action = Action.from(action)
      @per = per == @subject.kind ? nil : per
    end

    def_equals_and_hash @subject, @resource, @action, @amount, @per

    # The limit part, without the subject.
    def limit : Limit
      Limit.new(@resource, @amount, @action, @per)
    end

    # Parses a rule in the kernel's syntax or rctl(8)'s: subject abbreviations
    # (`u:`, `j:`, …), user names (`user:www`, resolved to the uid) and
    # amounts with units (`512m`) are accepted too.
    def self.parse(text : String) : Rule
      parts = text.strip.split(':')
      raise ParseError.new("not an rctl rule: #{text.inspect}") if parts.size < 4
      kind = Subject.parse_kind(parts.first)
      id = parts[1..-3].join(':')
      resource = Resource.from_kernel?(parts[-2]) || raise ParseError.new("unknown rctl resource #{parts[-2].inspect} in #{text.inspect}")
      action_part, eq, amount_part = parts.last.partition('=')
      raise ParseError.new("rctl rule without amount: #{text.inspect}") if eq.empty?
      amount_text, slash, per_text = amount_part.partition('/')
      per = slash.empty? ? nil : Subject.parse_kind(per_text)
      subject = kind.user? && !id.matches?(/\A\d+\z/) ? Rctl.user(id) : Subject.new(kind, id)
      new(subject, resource, Rctl.amount(amount_text), Action.new(action_part), per)
    rescue ex : ArgumentError
      raise ParseError.new("not an rctl rule: #{text.inspect} (#{ex.message})")
    end

    def to_s(io : IO) : Nil
      io << @subject << ':' << @resource.kernel_name << ':' << @action << '=' << @amount
      if per = @per
        io << '/' << per.kernel_name
      end
    end

    def inspect(io : IO) : Nil
      to_s(io)
    end
  end

  # The block of `Subject#limit`, `Rctl.limit` and a jail spec's `limits`:
  # one method per resource, each taking the amount and optionally the
  # action (default `deny`) and `per`.
  #
  # ```
  # FreeBSD::Rctl.jail("build").limit do
  #   memoryuse "2g" # deny allocations beyond 2 GiB
  #   maxproc 200
  #   pcpu 100 # one core
  #   readbps "50m", action: :throttle
  #   cputime 1.hour, action: :sigxcpu
  #   openfiles 1024, action: :log, per: :process
  # end
  # ```
  class Limits
    getter entries = [] of Limit

    # Adds a limit for `resource`.
    def limit(resource : Resource, amount : Int | String | Time::Span,
              action : Action | Symbol | Signal = Action::DENY, per : Subject::Kind? = nil) : self
      @entries << Limit.new(resource, Rctl.amount(amount), Action.from(action), per)
      self
    end

    {% for name in Resource.constants %}
      # Adds a limit for `{{ name.downcase }}` (see `Resource::{{ name }}`).
      def {{ name.downcase.id }}(amount : Int | String | Time::Span,
                               action : Action | Symbol | Signal = Action::DENY, per : Subject::Kind? = nil) : self
        limit(Resource::{{ name }}, amount, action, per)
      end
    {% end %}

    # The rules these limits make for `subject`.
    def rules_for(subject : Subject) : Array(Rule)
      @entries.map(&.for(subject))
    end
  end
end
