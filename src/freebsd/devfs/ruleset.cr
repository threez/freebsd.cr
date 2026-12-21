module FreeBSD::Devfs
  # The devfs mount the rule ioctls go to by default.
  DEV = "/dev"

  # A devfs ruleset: numbered (1..65535), global to the kernel, with rules
  # applied in ascending rule number to the device nodes of every devfs
  # mount that uses it.
  #
  # ```
  # set = FreeBSD::Devfs.ruleset(4)
  # set.rules.map(&.to_s) # => ["100 include 1", "200 include 2", ...]
  # set.apply(to: "/jails/web/dev")
  # ```
  struct Ruleset
    getter number : UInt16

    def initialize(number : Int)
      raise ArgumentError.new("rulesets are 1..65535 (0 means none): #{number}") unless 1 <= number <= UInt16::MAX
      @number = number.to_u16
    end

    def_equals_and_hash @number

    # Its rules, in the order they apply.
    def rules : Array(Rule)
      {% if flag?(:freebsd) %}
        list = [] of Rule
        Devfs.with_mount(DEV) do |fd|
          rule = LibDevfs::Rule.new
          rule.dr_magic = LibDevfs::DEVFS_MAGIC
          rule.dr_id = @number.to_u32 << 16
          loop do
            if LibDevfs.ioctl(fd, LibDevfs::DEVFSIO_RGETNEXT, pointerof(rule)) != 0
              errno = Errno.value
              break if errno.enoent?
              raise Error.from_errno("DEVFSIO_RGETNEXT", "ruleset #{@number}", errno)
            end
            list << Rule.from_lib(rule)
          end
        end
        list
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # True if the kernel knows this ruleset (it has rules or is in use).
    def exists? : Bool
      Devfs.rulesets.includes?(self)
    end

    # Adds `rule` (number 0: after the last one, in steps of 100) and returns
    # it with its number.
    def add(rule : Rule) : Rule
      {% if flag?(:freebsd) %}
        # The kernel numbers a rule 0 itself but does not say which number it
        # gave; number it here the same way (last rule + 100).
        rule = rule.with_number(next_number) if rule.number.zero?
        lib_rule = rule.to_lib(@number)
        Devfs.with_mount(DEV) do |fd|
          if LibDevfs.ioctl(fd, LibDevfs::DEVFSIO_RADD, pointerof(lib_rule)) != 0
            raise Error.from_errno("DEVFSIO_RADD", "ruleset #{@number}: #{rule}")
          end
        end
        rule
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    private def next_number : Int32
      last = rules.max_of?(&.number) || 0_u16 # empty when the ruleset does not exist
      number = last.to_i32 + 100
      raise Error.new("DEVFSIO_RADD", "ruleset #{@number}: no rule number left after #{last}") if number > UInt16::MAX
      number
    end

    # Adds the rules declared in the block (see `Rules`) and returns them
    # with their numbers.
    def add(&) : Array(Rule)
      rules = Rules.new
      with rules yield rules
      add(rules.entries)
    end

    # Adds several rules; all or nothing.
    def add(rules : Enumerable(Rule)) : Array(Rule)
      added = [] of Rule
      rules.each { |rule| added << add(rule) }
      added
    rescue ex
      added.try &.reverse_each { |rule| delete(rule.number) rescue nil }
      raise ex
    end

    # Deletes rule `number`.
    def delete(number : Int) : Nil
      {% if flag?(:freebsd) %}
        id = (@number.to_u32 << 16) | number.to_u16
        Devfs.with_mount(DEV) do |fd|
          if LibDevfs.ioctl(fd, LibDevfs::DEVFSIO_RDEL, pointerof(id)) != 0
            raise Error.from_errno("DEVFSIO_RDEL", "ruleset #{@number} rule #{number}")
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Deletes every rule (`devfs rule delset`). The kernel forgets the
    # ruleset unless a mount still uses it.
    def clear : Nil
      rules.reverse_each { |rule| delete(rule.number) }
    end

    # Replaces its rules with `rules`; if one is refused, the old rules are
    # put back.
    #
    # This is **not atomic**: the kernel has no call to swap a ruleset, so
    # the old rules are deleted before the new ones are added, and a mount
    # that looks the ruleset up in between sees it empty (the kernel also
    # forgets an empty ruleset nobody uses). To keep that window short and
    # rare, every new rule is converted to its kernel form first (a bad rule
    # raises before anything is deleted). If adding fails and putting the old
    # rules back fails as well, `RestoreError` is raised: it carries both
    # failures and the ruleset is then left incomplete, which the caller
    # must treat as an error (do not start jails that need it). Define
    # rulesets before the jails that use them start.
    def replace(rules : Enumerable(Rule)) : Array(Rule)
      list = rules.to_a
      {% if flag?(:freebsd) %}
        list.each { |rule| rule.to_lib(@number) } # fails here, not half way
      {% end %}
      old = exists? ? self.rules : [] of Rule
      clear
      begin
        add(list)
      rescue ex
        begin
          add(old)
        rescue err
          raise RestoreError.new("devfs ruleset #{@number}: #{ex.message}; restoring the old rules failed too: #{err.message}; the ruleset is incomplete", ex, err)
        end
        raise ex
      end
    end

    # Applies the ruleset once to the nodes that exist now on the devfs
    # mounted at `to` (`devfs -m to rule -s n applyset`).
    def apply(to mount : String | Path = DEV) : Nil
      ioctl_number(mount, {% if flag?(:freebsd) %}LibDevfs::DEVFSIO_SAPPLY{% else %}0_u64{% end %}, "DEVFSIO_SAPPLY")
    end

    # Makes it the ruleset of the devfs mounted at `on` (`devfs -m on
    # ruleset n`): it then applies to nodes that appear there.
    def use(on mount : String | Path) : Nil
      ioctl_number(mount, {% if flag?(:freebsd) %}LibDevfs::DEVFSIO_SUSE{% else %}0_u64{% end %}, "DEVFSIO_SUSE")
    end

    private def ioctl_number(mount, request : UInt64, op : String) : Nil
      {% if flag?(:freebsd) %}
        number = @number
        Devfs.with_mount(mount) do |fd|
          if LibDevfs.ioctl(fd, request, pointerof(number)) != 0
            raise Error.from_errno(op, "ruleset #{@number} on #{mount}")
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def to_s(io : IO) : Nil
      io << "ruleset " << @number
    end
  end

  # The block of `Devfs.define`, `Ruleset#add` and a jail spec's
  # `devfs_rules`: one rule per directive, applied in order.
  #
  # ```
  # FreeBSD::Devfs.define(10) do
  #   include_ruleset 4 # devfsrules_jail
  #   unhide "pf", "bpf*", "tun*"
  #   rule "tun*", group: "network", mode: 0o660
  #   hide type: :disk
  # end
  # ```
  class Rules
    getter entries = [] of Rule

    # Hides the nodes matching `pattern` (all nodes without one).
    def hide(pattern : String? = nil, *, type : Rule::DeviceType? = nil) : self
      add Rule.new(pattern, type: type, hide: true)
    end

    # Unhides the nodes matching each pattern (or of `type`).
    def unhide(*patterns : String, type : Rule::DeviceType? = nil) : self
      if patterns.empty?
        add Rule.new(type: type, unhide: true)
      else
        patterns.each { |pattern| add Rule.new(pattern, type: type, unhide: true) }
      end
      self
    end

    # Includes ruleset `ruleset` (devfs.rules' `include`).
    def include_ruleset(ruleset : Int) : self
      add Rule.including(ruleset)
    end

    # Any rule (see `Rule.new`).
    def rule(pattern : String? = nil, *, type : Rule::DeviceType? = nil, hide : Bool = false, unhide : Bool = false,
             user : Int | String? = nil, group : Int | String? = nil, mode : Int? = nil) : self
      add Rule.new(pattern, type: type, hide: hide, unhide: unhide, user: user, group: group, mode: mode)
    end

    # A rule in devfs(8) syntax (`"path 'usb/*' unhide"`).
    def rule(text : String) : self
      add Rule.parse(text)
    end

    def add(rule : Rule) : self
      @entries << rule
      self
    end
  end

  # The ruleset `number` (it need not exist yet).
  def self.ruleset(number : Int) : Ruleset
    Ruleset.new(number)
  end

  # Every ruleset the kernel knows.
  def self.rulesets : Array(Ruleset)
    {% if flag?(:freebsd) %}
      list = [] of Ruleset
      with_mount(DEV) do |fd|
        number = 0_u16
        loop do
          if LibDevfs.ioctl(fd, LibDevfs::DEVFSIO_SGETNEXT, pointerof(number)) != 0
            errno = Errno.value
            break if errno.enoent?
            raise Error.from_errno("DEVFSIO_SGETNEXT", "", errno)
          end
          list << Ruleset.new(number)
        end
      end
      list
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Defines ruleset `number` with the rules in the block (see `Rules`),
  # replacing whatever rules it had, and returns it.
  def self.define(number : Int, &) : Ruleset
    rules = Rules.new
    with rules yield rules
    set = Ruleset.new(number)
    set.replace(rules.entries)
    set
  end

  # Defines a new ruleset with the first unused number from `from` on.
  def self.define(*, from : Int = 1000, &) : Ruleset
    rules = Rules.new
    with rules yield rules
    set = Ruleset.new(free_number(from))
    set.add(rules.entries)
    set
  end

  # The first ruleset number from `from` on that the kernel does not use.
  def self.free_number(from : Int = 1000) : UInt16
    used = rulesets.map(&.number).to_set
    (from..UInt16::MAX).each { |number| return number.to_u16 unless used.includes?(number.to_u16) }
    raise Error.new("devfs", "no free devfs ruleset number from #{from}")
  end

  # Applies one rule to the nodes on the devfs at `to` now, without storing
  # it in a ruleset (`devfs -m to rule apply …`).
  def self.apply(rule : Rule, to mount : String | Path = DEV) : Nil
    {% if flag?(:freebsd) %}
      lib_rule = rule.to_lib(0)
      with_mount(mount) do |fd|
        if LibDevfs.ioctl(fd, LibDevfs::DEVFSIO_RAPPLY, pointerof(lib_rule)) != 0
          raise Error.from_errno("DEVFSIO_RAPPLY", "#{rule} on #{mount}")
        end
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Opens the devfs mount at `path` for the rule ioctls.
  # :nodoc:
  def self.with_mount(path : String | Path, &)
    {% if flag?(:freebsd) %}
      text = path.to_s
      raise ArgumentError.new("path contains a NUL byte") if text.byte_index(0_u8)
      # a symlink in the last component is refused (ELOOP/EMLINK) instead of
      # steering the rule ioctls to another devfs
      fd = LibC.open(text, LibC::O_RDONLY | LibC::O_CLOEXEC | LibC::O_NOFOLLOW)
      raise Error.from_errno("open", path.to_s) if fd < 0
      begin
        yield fd
      ensure
        LibC.close(fd)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
