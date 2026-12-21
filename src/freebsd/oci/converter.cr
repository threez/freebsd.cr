module FreeBSD::OCI
  # What `start` runs, from `process`.
  record ProcessPlan, args : Array(String), env : Hash(String, String), cwd : String,
    uid : UInt32, gid : UInt32, additional_gids : Array(UInt32), umask : UInt32? do
    # True when the command can run as the jail's root without a
    # credential change (`Jail::Handle#spawn` reports exec errors itself).
    def root? : Bool
      uid == 0 && gid == 0 && additional_gids.empty? && umask.nil?
    end
  end

  # The result of `OCI.convert`.
  class Conversion
    # The jail with its mounts, devfs rules and rctl limits; create it with
    # `Jail::Spec#create`.
    getter spec : Jail::Spec
    # The command of the container; nil when the config has no `process`.
    getter process : ProcessPlan?
    # Everything that was not honoured as written.
    getter warnings : Array(Warning)
    # The parent jail (`org.freebsd.parentJail` or `freebsd.jail.parent`)
    # by name; the lifecycle resolves it to a jid, a spec cannot.
    getter parent : String?
    # The absolute root directory of the container.
    getter root : String

    def initialize(@spec : Jail::Spec, @process : ProcessPlan?, @warnings : Array(Warning),
                   @parent : String?, @root : String)
    end

    def warnings?(kind : Warning::Kind) : Array(Warning)
      @warnings.select { |warning| warning.kind == kind }
    end
  end

  # Converts an OCI `config` to a jail. *id* names the jail; relative paths
  # (`root.path`, bind mount sources) are taken relative to *bundle*.
  # Nothing is created or touched on the system: the result is pure data
  # (see `Conversion`), so the mapping can be inspected and tested without
  # root.
  #
  # Mapping:
  #
  # | OCI | jail |
  # | --- | --- |
  # | `root.path` | `path` |
  # | `hostname`, `domainname` | `host.hostname`, `host.domainname` |
  # | `mounts` (`bind`, `nullfs`, `tmpfs`, `devfs`, `fdescfs`, `procfs`) | `Jail::Spec#mount` and friends |
  # | `freebsd.jail`, annotations `org.freebsd.jail.*` | jail parameters |
  # | `freebsd.devices`, `freebsd.devfs` | `Jail::Spec#devfs_rules` |
  # | `freebsd.network` | vnet, `vnet_interface`, `default_route` |
  # | `linux.resources` / `freebsd.resources` | rctl limits, cpuset |
  # | `process` | `ProcessPlan` |
  #
  # *policy* decides which host privileges the config may ask for (see
  # `Policy`); the default refuses a root outside the bundle, bind sources
  # outside it, `allow.*` permissions, devfs ruleset 0 and custom devfs rules,
  # host interfaces and more, with `PolicyError`. Pass `Policy.trusted` only
  # for configs nobody else can influence.
  def self.convert(config : Config, id : String, bundle : String | Path = ".", policy : Policy = Policy.default) : Conversion
    Converter.new(config, id, File.expand_path(bundle.to_s), policy).convert
  end

  # :nodoc:
  class Converter
    # Mount options that only matter for Linux bind mounts: dropped silently.
    SILENT_OPTIONS = %w[
      bind rbind private rprivate shared rshared slave rslave unbindable runbindable
      rw dev nodev suid exec atime relatime norelatime strictatime nodiratime diratime
      defaults remount
    ]
    # Mount types that exist only on Linux.
    LINUX_TYPES = %w[sysfs cgroup cgroup2 devpts mqueue proc_sys securityfs debugfs tracefs bpf pstore hugetlbfs]
    ALLOW_NAME  = /\A[a-z0-9_]+(\.[a-z0-9_]+)*\z/

    @warnings = [] of Warning
    @parent : String? = nil
    @devfs_rules = [] of Devfs::Rule
    @devfs_mounts = 0

    def initialize(@config : Config, @id : String, @bundle : String, @policy : Policy = Policy.default)
    end

    def convert : Conversion
      root = @config.root || raise InvalidConfigError.new("root is required")
      root_path = File.expand_path(root.path, @bundle)
      @policy.check_root!(root_path, @bundle)
      spec = Jail::Spec.new(@id)
      spec.path(root_path)
      @config.hostname.try { |name| spec.hostname(name) }
      @config.domainname.try { |name| spec.domainname(name) }

      @warnings << Warning.new(:unsupported, "root.readonly", "a read-only root is not applied; mount the rootfs read-only with nullfs instead") if root.readonly?
      warn_unmapped("", @config.json_unmapped)
      linux_warnings
      hooks_warnings

      apply_jail(spec)
      apply_annotations(spec)
      apply_network(spec)
      build_devfs_rules
      apply_mounts(spec)
      apply_devfs_rules(spec)
      apply_resources(spec)
      Conversion.new(spec, process_plan, @warnings, @parent, root_path)
    end

    # --- jail parameters --------------------------------------------------

    private def apply_jail(spec : Jail::Spec) : Nil
      jail = @config.freebsd.try(&.jail) || return
      jail.parent.try do |name|
        @policy.check_parent_jail!("freebsd.jail.parent")
        @parent = name
      end
      host = jail.host
      spec.host(sys(host, "freebsd.jail.host", {"new", "inherit"})) if host
      mode_or_addresses(spec, jail.ip4, jail.ip4_addr, jail.json_unmapped["ip4.addr"]?, 4)
      mode_or_addresses(spec, jail.ip6, jail.ip6_addr, jail.json_unmapped["ip6.addr"]?, 6)
      vnet = jail.vnet
      if vnet
        mode = sys(vnet, "freebsd.jail.vnet", {"new", "inherit"})
        spec.vnet(mode)
      end
      jail.allow.each { |name| allow(spec, name, true, "freebsd.jail.allow") }
      jail.sysvmsg.try { |value| spec.sysvmsg(sysv(value, "freebsd.jail.sysvmsg")) }
      jail.sysvsem.try { |value| spec.sysvsem(sysv(value, "freebsd.jail.sysvsem")) }
      jail.sysvshm.try { |value| spec.sysvshm(sysv(value, "freebsd.jail.sysvshm")) }
      statfs = jail.enforce_statfs || jail.json_unmapped["enforce_statfs"]?.try(&.as_i?)
      if statfs
        @policy.check_enforce_statfs!(statfs.to_i32, "freebsd.jail.enforceStatfs")
        spec.enforce_statfs(statfs)
      end
      jail.json_unmapped.each do |key, _|
        next if key.in?("ip4.addr", "ip6.addr", "enforce_statfs")
        @warnings << Warning.new(:unsupported, "freebsd.jail.#{key}", "unknown jail setting, not applied")
      end
    end

    private def sys(value : String, field : String, allowed = {"new", "inherit", "disable"}) : Jail::Sys
      unless allowed.includes?(value)
        raise InvalidConfigError.new("#{field} must be one of #{allowed.join(", ")}: #{value.inspect}")
      end
      Jail::Sys.parse(value)
    end

    private def sysv(value : String, field : String) : Jail::Sys
      mode = sys(value, field)
      @policy.check_sysv!(mode, field)
      mode
    end

    private def mode_or_addresses(spec : Jail::Spec, mode : String?, addrs : (Array(String) | String)?,
                                  alias_value : JSON::Any?, family : Int32) : Nil
      list = addresses(addrs) || alias_value.try { |any| addresses(any.as_s? || any.as_a?.try(&.map(&.as_s))) }
      if list && !list.empty?
        spec.param("ip#{family}.addr", list)
      elsif mode
        value = sys(mode, "freebsd.jail.ip#{family}")
        family == 4 ? spec.ip4(value) : spec.ip6(value)
      end
    end

    private def addresses(value : (Array(String) | String)?) : Array(String)?
      case value
      in Nil           then nil
      in String        then value.split(',').map(&.strip).reject(&.empty?)
      in Array(String) then value
      end
    end

    private def allow(spec : Jail::Spec, name : String, value : Bool, field : String) : Nil
      unless ALLOW_NAME.matches?(name)
        raise InvalidConfigError.new("#{field}: not a jail permission name: #{name.inspect}")
      end
      # Turning a permission off is always fine; turning one on needs a grant.
      @policy.check_permission!(name, field) if value
      value ? spec.allow(name) : spec.deny(name)
    end

    # Annotations as ocijail reads them: `org.freebsd.jail.allow.<perm>`,
    # `.vnet`, `.ip4.addr`, `.ip6.addr`, `.jid`, `.sysvmsg|sem|shm`,
    # and `org.freebsd.parentJail`. They override `freebsd.jail`.
    private def apply_annotations(spec : Jail::Spec) : Nil
      prefix = "org.freebsd.jail."
      @config.annotations.each do |key, value|
        if key == "org.freebsd.parentJail"
          @policy.check_parent_jail!("annotations[#{key.inspect}]")
          @parent = value
        elsif key.starts_with?(prefix)
          apply_jail_annotation(spec, key, key.lchop(prefix), value)
        end
      end
    end

    private def apply_jail_annotation(spec : Jail::Spec, key : String, name : String, value : String) : Nil
      case name
      when .starts_with?("allow.")
        flag = parse_bool(value, key)
        allow(spec, name.lchop("allow."), flag, key)
      when "vnet"
        spec.vnet(sys(value, key, {"new", "inherit"}))
      when "ip4.addr"
        spec.param("ip4.addr", addresses(value) || [] of String)
      when "ip6.addr"
        spec.param("ip6.addr", addresses(value) || [] of String)
      when "jid"
        @policy.check_fixed_jid!(key)
        jid = value.to_i? || raise InvalidConfigError.new("#{key} must be a number: #{value.inspect}")
        spec.jid(jid)
      when "sysvmsg" then spec.sysvmsg(sysv(value, key))
      when "sysvsem" then spec.sysvsem(sysv(value, key))
      when "sysvshm" then spec.sysvshm(sysv(value, key))
      else
        @warnings << Warning.new(:unsupported, "annotations[#{key.inspect}]", "unknown jail annotation, not applied")
      end
    end

    private def parse_bool(value : String, field : String) : Bool
      case value.downcase
      when "true", "1", "yes" then true
      when "false", "0", "no" then false
      else
        raise InvalidConfigError.new("#{field} must be true or false: #{value.inspect}")
      end
    end

    # Without addresses or a vnet a jail has no network at all; like a
    # container runtime's default, share the host's stacks.
    private def apply_network(spec : Jail::Spec) : Nil
      if net = @config.freebsd.try(&.network)
        spec.vnet
        net.interfaces.each_with_index do |iface, index|
          @policy.check_interface!(iface.name, "freebsd.network.interfaces[#{index}].name")
          addrs = iface.addresses
          flag = iface.up?
          spec.vnet_interface(iface.name) do
            addrs.each { |addr| address(addr) }
            up(flag)
          end
        end
        spec.loopback(net.loopback?)
        net.default_route.try { |gateway| spec.default_route(gateway) }
      end
      return if spec.has_key?("vnet")
      spec.ip4(Jail::Sys::Inherit) unless spec.has_key?("ip4") || spec.has_key?("ip4.addr")
      spec.ip6(Jail::Sys::Inherit) unless spec.has_key?("ip6") || spec.has_key?("ip6.addr")
    end

    # --- mounts -----------------------------------------------------------

    private def apply_mounts(spec : Jail::Spec) : Nil
      @config.mounts.each_with_index do |entry, index|
        field = "mounts[#{index}]"
        dest = clean_path(entry.destination)
        type = entry.type
        type = entry.source ? "bind" : nil if type.nil? || type.empty?
        case type
        when "bind", "rbind", "nullfs"
          source = entry.source || raise InvalidConfigError.new("#{field}.source is required for a #{type} mount")
          source = File.expand_path(source, @bundle)
          @policy.check_bind_source!(source, @bundle, "#{field}.source")
          mount = Mount::Spec.nullfs(source, dest)
          apply_options(mount, entry, field)
          # A bind mount keeps the source's setuid binaries working: a config
          # that does not say `nosuid` gets it anyway.
          mount.nosuid if @policy.bind_nosuid?
          spec.mount(mount)
        when "tmpfs"
          mount = Mount::Spec.tmpfs(dest)
          apply_options(mount, entry, field)
          spec.mount(mount)
        when "devfs"
          ruleset = devfs_ruleset(entry, field)
          @devfs_mounts += 1
          mount_devfs(spec, dest, ruleset, entry, field)
        when "fdescfs"
          spec.mount(Mount::Spec.fdescfs(dest))
          warn_options(entry, field)
        when "procfs", "proc"
          spec.mount(Mount::Spec.procfs(dest))
          warn_options(entry, field)
        else
          kind = LINUX_TYPES.includes?(type) ? "a Linux-only filesystem" : "an unknown filesystem type"
          @warnings << Warning.new(:unsupported, "#{field}.type", "#{type.inspect} is #{kind}; mount skipped (#{dest})")
        end
      end
    end

    # The `ruleset=N` option of a devfs mount, checked against the policy. A
    # `ruleset=` value that is not a number is an error, not "no ruleset"
    # (which would mean the jail default).
    private def devfs_ruleset(entry : MountEntry, field : String) : Int32?
      numbers = entry.options.compact_map do |opt|
        next unless text = opt.lchop?("ruleset=")
        text.to_i? || raise InvalidConfigError.new("#{field}.options: ruleset must be a number: #{opt.inspect}")
      end
      numbers.last?.try do |number|
        @policy.check_devfs_ruleset!(number, "#{field}.options")
        number
      end
    end

    private def mount_devfs(spec : Jail::Spec, dest : String, ruleset : Int32?, entry : MountEntry, field : String) : Nil
      spec.mount_devfs(dest, ruleset: ruleset)
      warn_options(entry, field, ["ruleset"])
    end

    private def warn_options(entry : MountEntry, field : String, known : Array(String) = [] of String) : Nil
      entry.options.each do |opt|
        name = opt.partition('=')[0]
        next if SILENT_OPTIONS.includes?(name) || known.includes?(name) || name.in?("ro", "nosuid", "noexec")
        @warnings << Warning.new(:ignored, "#{field}.options", "option #{opt.inspect} does not apply to #{entry.type}")
      end
    end

    private def apply_options(mount : Mount::Spec, entry : MountEntry, field : String) : Nil
      tmpfs = mount.type == "tmpfs"
      entry.options.each do |opt|
        name, eq, value = opt.partition('=')
        case name
        when "ro"          then mount.read_only
        when "nosuid"      then mount.nosuid
        when "noexec"      then mount.noexec
        when "noatime"     then mount.noatime
        when "nosymfollow" then mount.nosymfollow
        when "sync"        then mount.synchronous
        when "async"       then mount.async
        when "size", "mode", "uid", "gid", "nr_inodes", "inodes"
          if tmpfs && !eq.empty?
            apply_tmpfs_option(mount, name, value, field)
          else
            @warnings << Warning.new(:ignored, "#{field}.options", "option #{opt.inspect} only applies to tmpfs")
          end
        else
          next if SILENT_OPTIONS.includes?(name)
          @warnings << Warning.new(:ignored, "#{field}.options", "unknown mount option #{opt.inspect}")
        end
      end
    end

    private def apply_tmpfs_option(mount : Mount::Spec, name : String, value : String, field : String) : Nil
      case name
      when "size"
        mount.option("size", size_bytes(value, field))
      when "mode"
        mode = value.to_i?(8) || raise InvalidConfigError.new("#{field}: tmpfs mode must be octal: #{value.inspect}")
        mount.option("mode", mode.to_s(8))
      when "uid", "gid"
        mount.option(name, value)
      else # nr_inodes, inodes
        mount.option("inodes", value)
      end
    end

    # Linux tmpfs sizes take k/m/g suffixes (or %); nmount wants bytes.
    private def size_bytes(value : String, field : String) : String
      match = value.match(/\A(\d+)([kmg])?\z/i)
      unless match
        raise InvalidConfigError.new("#{field}: unsupported tmpfs size #{value.inspect}")
      end
      shift = match[2]?.try { |unit| 10 * ("kmg".index!(unit.downcase) + 1) } || 0
      number = match[1].to_u64? || raise InvalidConfigError.new("#{field}: tmpfs size too large: #{value.inspect}")
      # `<<` drops bits silently: 2^34 GiB would become 0, which tmpfs reads as "unlimited".
      raise InvalidConfigError.new("#{field}: tmpfs size too large: #{value.inspect}") if number > (UInt64::MAX >> shift)
      (number << shift).to_s
    end

    private def clean_path(path : String) : String
      parts = [] of String
      path.split('/') do |part|
        case part
        when "", "." then next
        when ".."
          raise InvalidConfigError.new("mount destination escapes the root: #{path.inspect}") if parts.empty?
          parts.pop
        else parts << part
        end
      end
      "/" + parts.join('/')
    end

    # --- devfs ------------------------------------------------------------

    private def build_devfs_rules : Nil
      fb = @config.freebsd || return
      section = fb.devfs
      return if section.nil? && fb.devices.empty?
      section.try(&.include_ruleset).try do |number|
        @policy.check_devfs_ruleset!(number, "freebsd.devfs.include") unless number == 0
      end
      include_number = section.try(&.include_ruleset) || 4
      @devfs_rules << Devfs::Rule.including(include_number) if include_number != 0
      fb.devices.each_with_index do |device, index|
        pattern = device.path.lchop("/dev/").lchop('/')
        @policy.check_device!(pattern, "freebsd.devices[#{index}].path")
        @devfs_rules << Devfs::Rule.new(pattern, unhide: true, user: device.uid, group: device.gid,
          mode: device.file_mode.try(&.to_u16))
      end
      section.try &.rules.each_with_index do |text, index|
        @policy.check_devfs_rules!("freebsd.devfs.rules[#{index}]")
        @devfs_rules << Devfs::Rule.parse(text)
      end
    end

    private def apply_devfs_rules(spec : Jail::Spec) : Nil
      return if @devfs_rules.empty?
      if @devfs_mounts == 0
        @warnings << Warning.new(:unsupported, "freebsd.devfs", "devfs rules declared but no devfs mount to apply them to")
        return
      end
      rules = @devfs_rules
      spec.devfs_rules { rules.each { |rule| add(rule) } }
    end

    # --- resources --------------------------------------------------------

    private def apply_resources(spec : Jail::Spec) : Nil
      fb = @config.freebsd
      {% for pair in [["linux", "@config.linux.try(&.resources)"], ["freebsd", "fb.try(&.resources)"]] %}
        if resources = {{ pair[1].id }}
          resources(spec, resources, {{ pair[0] }} + ".resources")
        end
      {% end %}
    end

    private def resources(spec : Jail::Spec, resources : Resources, field : String) : Nil
      warn_unmapped(field, resources.json_unmapped)
      if memory = resources.memory
        warn_unmapped("#{field}.memory", memory.json_unmapped)
        if (limit = memory.limit) && limit > 0
          spec.limit(Rctl::Resource::Vmemoryuse, limit)
          @warnings << Warning.new(:approximated, "#{field}.memory.limit",
            "applied as an rctl vmemoryuse limit (address space), the only deniable memory limit")
        end
      end
      if cpu = resources.cpu
        warn_unmapped("#{field}.cpu", cpu.json_unmapped)
        cpu_resources(spec, cpu, field)
      end
      if pids = resources.pids
        warn_unmapped("#{field}.pids", pids.json_unmapped)
        if (limit = pids.limit) && limit > 0
          spec.limit(Rctl::Resource::Maxproc, limit)
        end
      end
    end

    private def cpu_resources(spec : Jail::Spec, cpu : CpuResources, field : String) : Nil
      if (quota = cpu.quota) && quota > 0
        period = cpu.period || 100_000_u64
        raise InvalidConfigError.new("#{field}.cpu.period must not be 0") if period == 0
        scaled = quota.to_u64.to_u128 * 100 // period
        raise InvalidConfigError.new("#{field}.cpu.quota is too large: #{quota}") if scaled > UInt64::MAX
        percent = {scaled.to_u64, 1_u64}.max
        spec.limit(Rctl::Resource::Pcpu, percent)
        @warnings << Warning.new(:approximated, "#{field}.cpu.quota", "applied as an rctl pcpu limit of #{percent}%")
      end
      if cpus = cpu.cpus
        begin
          Cpuset.list(cpus)
        rescue ex : ArgumentError
          raise InvalidConfigError.new("#{field}.cpu.cpus: #{ex.message}")
        end
        spec.cpus(cpus)
      end
      @warnings << Warning.new(:unsupported, "#{field}.cpu.shares", "CPU weights have no FreeBSD equivalent") if cpu.shares
      @warnings << Warning.new(:unsupported, "#{field}.cpu.mems", "memory node binding is not applied") if cpu.mems
    end

    # --- process ----------------------------------------------------------

    private def process_plan : ProcessPlan?
      proc = @config.process || return
      warn_unmapped("process", proc.json_unmapped)
      @warnings << Warning.new(:unsupported, "process.terminal", "no pty is allocated; stdio is used as given") if proc.terminal?
      @warnings << Warning.new(:unsupported, "process.capabilities", "Linux capabilities do not exist; the jail's privilege set applies") if proc.capabilities
      @warnings << Warning.new(:ignored, "process.noNewPrivileges", "no FreeBSD equivalent") if proc.no_new_privileges
      @warnings << Warning.new(:unsupported, "process.rlimits", "resource limits are not applied; use resources (rctl)") unless proc.rlimits.empty?
      @warnings << Warning.new(:ignored, "process.user.username", "only uid and gid are used") if proc.user.username
      env = {} of String => String
      proc.env.each_with_index do |pair, index|
        key, eq, value = pair.partition('=')
        raise InvalidConfigError.new("process.env[#{index}] is not NAME=value: #{pair.inspect}") if eq.empty? || key.empty?
        env[key] = value
      end
      user = proc.user
      ProcessPlan.new(proc.args, env, proc.cwd, user.uid, user.gid, user.additional_gids, user.umask)
    end

    # --- diagnostics --------------------------------------------------------

    private def linux_warnings : Nil
      linux = @config.linux || return
      linux.json_unmapped.each_key do |key|
        @warnings << Warning.new(:unsupported, "linux.#{key}", "Linux-only setting, not applied")
      end
    end

    private def hooks_warnings : Nil
      hooks = @config.hooks || return
      warn_unmapped("hooks", hooks.json_unmapped)
      @warnings << Warning.new(:unsupported, "hooks", "hooks are not run") unless hooks.empty?
    end

    private def warn_unmapped(field : String, unmapped : Hash(String, JSON::Any)) : Nil
      unmapped.each_key do |key|
        @warnings << Warning.new(:unsupported, field.empty? ? key : "#{field}.#{key}", "not supported, ignored")
      end
    end
  end
end
