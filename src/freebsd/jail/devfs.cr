require "../devfs"
require "./mount"

# devfs rulesets for the jail spec (`devfs_rules`). Needs `freebsd/jail/mount` for the filesystem.
# Opt-in: `require "freebsd/jail/devfs"`.
class FreeBSD::Jail::Spec
  getter devfs_rules = [] of Devfs::Rule
  @devfs_number : Int32? = nil
  @devfs_number_given = false

  # Declares the devfs ruleset of the jail (see `FreeBSD::Devfs::Rules`):
  # defined before the jail is created (as `number`, or the first free
  # number from 1000 on), set as its `devfs_ruleset`, used by
  # `mount_devfs`, and deleted again by `Jail.with` / `#teardown`.
  #
  # ```
  # devfs_rules do
  #   include_ruleset 4 # devfsrules_jail
  #   unhide "pf", "bpf*"
  # end
  # ```
  def devfs_rules(number : Int? = nil, &) : self
    rules = Devfs::Rules.new
    with rules yield rules
    @devfs_rules.concat(rules.entries)
    if number
      @devfs_number = number.to_i32
      @devfs_number_given = true
    end
    self
  end

  # The devfs ruleset number `devfs_rules` uses: the one given, or the one
  # picked when the jail was created (nil before that).
  def devfs_rules_number : Int32?
    @devfs_number
  end

  private def define_devfs_rules : Devfs::Ruleset?
    return if @devfs_rules.empty?
    number = @devfs_number ||= Devfs.free_number.to_i32
    set = Devfs.ruleset(number)
    set.replace(@devfs_rules)
    set("devfs_ruleset", number.to_s)
    set
  end

  private def default_devfs_ruleset : Int32
    if !@devfs_rules.empty? && (number = @devfs_number)
      return number
    end
    self["devfs_ruleset"].try(&.to_i?) || 4
  end

  private def default_devfs_ruleset : Int32
    if !@devfs_rules.empty? && (number = @devfs_number)
      return number
    end
    previous_def
  end

  private def prepare(undo : Array(Proc(Nil))) : Nil
    if set = define_devfs_rules
      undo << -> {
        set.clear rescue nil
        @devfs_number = nil unless @devfs_number_given
      }
    end
    previous_def
  end

  private def release : Nil
    previous_def
    if (number = @devfs_number) && !@devfs_rules.empty?
      Devfs.ruleset(number).clear rescue nil
      @devfs_number = nil unless @devfs_number_given
    end
  end
end
