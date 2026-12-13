require "system/user"

module FreeBSD::Rctl
  # Who a rule applies to, or whose usage to read: a process, a user, a login
  # class or a jail. Build one with `Rctl.process`, `Rctl.user`,
  # `Rctl.loginclass` or `Rctl.jail`.
  #
  # ```
  # web = FreeBSD::Rctl.jail("web")
  # web.limit do
  #   memoryuse "512m"
  #   maxproc 100
  # end
  # web.usage[:memoryuse] # => 123456789
  # web.rules             # => [jail:web:memoryuse:deny=536870912, ...]
  # web.unlimit           # removes every rule for jail "web"
  # ```
  struct Subject
    enum Kind
      Process
      User
      Loginclass
      Jail

      def kernel_name : String
        to_s.downcase
      end
    end

    getter kind : Kind
    # The pid, numeric uid, login class name or jail name, as the kernel
    # writes it.
    getter id : String

    def initialize(@kind : Kind, id : String | Int)
      @id = id.to_s
      raise ArgumentError.new("rctl subject id must not be empty") if @id.empty?
      raise ArgumentError.new("rctl subject id must not contain ':', ',' or '/': #{@id.inspect}") if @id.matches?(/[:,\/=\s]/)
      if kind.process? || kind.user?
        raise ArgumentError.new("#{kind.kernel_name} id must be numeric: #{@id.inspect}") unless @id.matches?(/\A\d+\z/)
      end
    end

    def_equals_and_hash @kind, @id

    # Parses `"jail:web"` (full subject names, as the kernel writes them;
    # rctl(8)'s abbreviations `p`, `u`, `l`, `j` are accepted too).
    def self.parse(text : String) : Subject
      kind, sep, id = text.partition(':')
      raise ParseError.new("not an rctl subject: #{text.inspect}") if sep.empty?
      new(parse_kind(kind), id)
    rescue ex : ArgumentError
      raise ParseError.new(ex.message || "not an rctl subject: #{text.inspect}")
    end

    # :nodoc:
    def self.parse_kind(name : String) : Kind
      case name
      when "p" then Kind::Process
      when "u" then Kind::User
      when "l" then Kind::Loginclass
      when "j" then Kind::Jail
      else          Kind.parse?(name) || raise ParseError.new("unknown rctl subject: #{name.inspect}")
      end
    end

    # The resources this subject uses right now (`rctl -u`). Resources this
    # binding does not know (from a newer kernel) are left out.
    def usage : Hash(Resource, Int64)
      Rctl.usage(self)
    end

    # The rules for this subject, optionally only those for `resource`.
    def rules(resource : Resource? = nil) : Array(Rule)
      Rctl.rules(self, resource)
    end

    # Every rule that applies to this process, including user, login class
    # and jail rules (`rctl -l`). Only for process subjects.
    def limits : Array(Rule)
      raise ArgumentError.new("limits are only defined for processes, not #{kind.kernel_name}s") unless kind.process?
      Rctl.limits(@id.to_i64)
    end

    # Adds one rule for this subject and returns it.
    def limit(resource : Resource, amount : Int | String | Time::Span,
              action : Action | Symbol | Signal = Action::DENY, per : Kind? = nil) : Rule
      Rctl.add(self, resource, amount, action, per)
    end

    # Adds the rules declared in the block (see `Limits`) and returns them.
    # If the kernel rejects one, the rules already added are removed again.
    #
    # ```
    # FreeBSD::Rctl.user(1001).limit do
    #   maxproc 50
    #   memoryuse "1g", action: :log
    #   pcpu 25, per: :process
    # end
    # ```
    def limit(&) : Array(Rule)
      limits = Limits.new
      with limits yield limits
      Rctl.add(limits.rules_for(self))
    end

    # Removes this subject's rules, or only those for `resource`.
    def unlimit(resource : Resource? = nil) : Nil
      Rctl.remove(Rctl.filter(self, resource))
    end

    def to_s(io : IO) : Nil
      io << @kind.kernel_name << ':' << @id
    end
  end

  # The process `pid` (default: this process).
  def self.process(pid : Int = ::Process.pid) : Subject
    Subject.new(Subject::Kind::Process, pid)
  end

  # The user with uid `uid`, or the user called `name`.
  def self.user(uid : Int) : Subject
    Subject.new(Subject::Kind::User, uid)
  end

  # :ditto:
  def self.user(name : String) : Subject
    return Subject.new(Subject::Kind::User, name) if name.matches?(/\A\d+\z/)
    user = System::User.find_by?(name: name) || raise ArgumentError.new("no such user: #{name}")
    Subject.new(Subject::Kind::User, user.id)
  end

  # The login class `name` (login.conf(5)).
  def self.loginclass(name : String) : Subject
    Subject.new(Subject::Kind::Loginclass, name)
  end

  # The jail called `name`. Rules may be added before the jail exists; they
  # apply from its start and stay after it is removed.
  def self.jail(name : String) : Subject
    Subject.new(Subject::Kind::Jail, name)
  end
end
