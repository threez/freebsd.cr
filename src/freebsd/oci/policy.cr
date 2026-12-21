module FreeBSD::OCI
  # The config.json grants itself something the `Policy` does not allow.
  class PolicyError < InvalidConfigError
    # The config.json field that asked for it, for example `mounts[2].source`.
    getter field : String

    def initialize(@field : String, message : String)
      super("#{@field}: #{message} (not allowed by the OCI policy)")
    end
  end

  # What a config.json may ask the host for. A config.json is written by
  # whoever built the bundle; on its own it can mount any host directory, take
  # every device node (`ruleset=0`), turn on `allow.mount`, `allow.raw_sockets`
  # and so on, move host network interfaces into the container and use `/` as
  # its root. A `Policy` names what the caller grants; everything else raises
  # `PolicyError`, and `OCI.convert` / `Runtime` use `Policy.default` unless
  # given another one.
  #
  # `Policy.default` is the restrictive one:
  #
  # - the root directory, and every bind mount source, must be below the
  #   bundle directory (symlinks resolved) or below one of `root_prefixes` /
  #   `bind_sources`; `/` is never accepted unless a prefix is `/`;
  # - bind mounts are mounted `nosuid`, whatever the config says;
  # - no `allow.*` jail permission, no host network interface, no parent
  #   jail, no fixed jid, no shared SysV IPC;
  # - devfs: only the rulesets in `devfs_rulesets` (default: 4, the jail
  #   ruleset), never ruleset 0 (every device node), no own devfs rules and no
  #   `freebsd.devices` other than those matching `devices`;
  # - `enforce_statfs` below 2 (which shows the host's mounts) is refused.
  #
  # Granting is explicit:
  #
  # ```
  # policy = FreeBSD::OCI::Policy.new(
  #   bind_sources: ["/srv/volumes"],
  #   allow_permissions: ["raw_sockets", "set_hostname"],
  #   devices: ["pf"],
  # )
  # runtime = FreeBSD::OCI::Runtime.new(policy: policy)
  #
  # # A config.json from a source you control completely (a test, a local
  # # build): everything is granted.
  # FreeBSD::OCI.convert(config, "web", bundle, policy: FreeBSD::OCI::Policy.trusted)
  # ```
  class Policy
    # Directories (absolute) other than the bundle that `root.path` may be below.
    getter root_prefixes : Array(String)
    # Directories (absolute) that bind mount sources may be below, besides the bundle.
    getter bind_sources : Array(String)
    # Jail permissions the config may enable: `"raw_sockets"` for `allow.raw_sockets`.
    getter allow_permissions : Array(String)
    # devfs rulesets a mount or `freebsd.devfs.include` may name.
    getter devfs_rulesets : Array(Int32)
    # Device path patterns (glob, relative to /dev) `freebsd.devices` may unhide.
    getter devices : Array(String)
    # Host network interface names that `freebsd.network.interfaces` may move into the container.
    getter interfaces : Array(String)
    # The smallest `enforce_statfs` value the config may set.
    getter min_enforce_statfs : Int32

    getter? unfiltered_devfs : Bool
    getter? devfs_rules : Bool
    getter? parent_jail : Bool
    getter? fixed_jid : Bool
    getter? shared_sysv_ipc : Bool
    getter? bind_nosuid : Bool
    getter? trusted : Bool

    def initialize(*, @root_prefixes : Array(String) = [] of String,
                   @bind_sources : Array(String) = [] of String,
                   @allow_permissions : Array(String) = [] of String,
                   @devfs_rulesets : Array(Int32) = [4],
                   @devices : Array(String) = [] of String,
                   @interfaces : Array(String) = [] of String,
                   @min_enforce_statfs : Int32 = 2,
                   @unfiltered_devfs : Bool = false,
                   @devfs_rules : Bool = false,
                   @parent_jail : Bool = false,
                   @fixed_jid : Bool = false,
                   @shared_sysv_ipc : Bool = false,
                   @bind_nosuid : Bool = true,
                   @trusted : Bool = false)
      (@root_prefixes + @bind_sources).each do |prefix|
        raise ArgumentError.new("policy prefixes must be absolute paths: #{prefix.inspect}") unless prefix.starts_with?('/')
      end
    end

    # The restrictive policy used when none is given.
    def self.default : Policy
      new
    end

    # Grants everything and applies no `nosuid`: for configs you wrote
    # yourself. Never use it for a config.json that someone else can edit.
    def self.trusted : Policy
      new(trusted: true, bind_nosuid: false, min_enforce_statfs: 0, unfiltered_devfs: true, devfs_rules: true,
        parent_jail: true, fixed_jid: true, shared_sysv_ipc: true)
    end

    # :nodoc:
    def check_root!(path : String, bundle : String) : Nil
      return if trusted?
      unless below_any?(path, [bundle] + @root_prefixes)
        raise PolicyError.new("root.path", "#{path.inspect} is not below the bundle #{bundle.inspect}#{prefix_hint(@root_prefixes)}")
      end
    end

    # :nodoc:
    def check_bind_source!(source : String, bundle : String, field : String) : Nil
      return if trusted?
      unless below_any?(source, [bundle] + @bind_sources)
        raise PolicyError.new(field, "bind source #{source.inspect} is not below the bundle #{bundle.inspect}#{prefix_hint(@bind_sources)}")
      end
    end

    # :nodoc:
    def check_permission!(name : String, field : String) : Nil
      return if trusted? || @allow_permissions.includes?(name.lchop("allow."))
      raise PolicyError.new(field, "jail permission allow.#{name.lchop("allow.")} is not granted")
    end

    # :nodoc:
    def check_devfs_ruleset!(number : Int32, field : String) : Nil
      return if trusted?
      if number == 0
        raise PolicyError.new(field, "devfs ruleset 0 shows every device node") unless unfiltered_devfs?
      elsif !@devfs_rulesets.includes?(number)
        raise PolicyError.new(field, "devfs ruleset #{number} is not granted")
      end
    end

    # :nodoc:
    def check_device!(pattern : String, field : String) : Nil
      return if trusted? || @devices.any? { |allowed| File.match?(allowed, pattern) }
      raise PolicyError.new(field, "device #{pattern.inspect} is not granted")
    end

    # :nodoc:
    def check_devfs_rules!(field : String) : Nil
      raise PolicyError.new(field, "own devfs rules are not granted") unless trusted? || devfs_rules?
    end

    # :nodoc:
    def check_interface!(name : String, field : String) : Nil
      return if trusted? || @interfaces.includes?(name)
      raise PolicyError.new(field, "host interface #{name.inspect} is not granted")
    end

    # :nodoc:
    def check_enforce_statfs!(value : Int32, field : String) : Nil
      return if trusted? || value >= @min_enforce_statfs
      raise PolicyError.new(field, "enforce_statfs #{value} shows more of the host than the policy's minimum #{@min_enforce_statfs}")
    end

    # :nodoc:
    def check_parent_jail!(field : String) : Nil
      raise PolicyError.new(field, "a parent jail is not granted") unless trusted? || parent_jail?
    end

    # :nodoc:
    def check_fixed_jid!(field : String) : Nil
      raise PolicyError.new(field, "a fixed jid is not granted") unless trusted? || fixed_jid?
    end

    # :nodoc:
    def check_sysv!(value : Jail::Sys, field : String) : Nil
      return if trusted? || shared_sysv_ipc? || !value.inherit?
      raise PolicyError.new(field, "sharing the host's SysV IPC is not granted")
    end

    # *path* lexically normalised, then with symlinks resolved as far as the
    # path exists: what nmount(2) would actually reach.
    # :nodoc:
    def self.real_path(path : String) : String
      expanded = File.expand_path(path)
      rest = [] of String
      current = expanded
      loop do
        base = File.realpath(current)
        return rest.empty? ? base : File.join([base] + rest.reverse)
      rescue File::Error
        parent = File.dirname(current)
        return expanded if parent == current
        rest << File.basename(current)
        current = parent
      end
    end

    private def below_any?(path : String, prefixes : Array(String)) : Bool
      real = Policy.real_path(path)
      prefixes.any? do |prefix|
        base = Policy.real_path(prefix)
        base == "/" || real == base || real.starts_with?("#{base}/")
      end
    end

    private def prefix_hint(prefixes : Array(String)) : String
      prefixes.empty? ? "" : " or #{prefixes.map(&.inspect).join(", ")}"
    end
  end
end
