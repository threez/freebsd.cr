require "json"
require "../safe_fs"

module FreeBSD::OCI
  # The runtime-spec versions this module reads: any 1.x.
  SUPPORTED_MAJOR = 1

  # The user a process runs as (`process.user`).
  struct UserSpec
    include JSON::Serializable

    getter uid : UInt32 = 0
    getter gid : UInt32 = 0
    getter umask : UInt32?
    @[JSON::Field(key: "additionalGids")]
    getter additional_gids : Array(UInt32) = [] of UInt32
    # Windows only in the spec; kept so it can be reported.
    getter username : String?
  end

  # `process.rlimits` entry (`{"type": "RLIMIT_NOFILE", "hard": 1024, "soft": 1024}`).
  struct RlimitSpec
    include JSON::Serializable

    getter type : String
    getter hard : UInt64
    getter soft : UInt64
  end

  # The `process` object: what `start` runs.
  class ProcessSpec
    include JSON::Serializable
    include JSON::Serializable::Unmapped

    getter? terminal : Bool = false
    getter cwd : String = "/"
    getter env : Array(String) = [] of String
    getter args : Array(String) = [] of String
    getter user : UserSpec = UserSpec.from_json("{}")
    getter rlimits : Array(RlimitSpec) = [] of RlimitSpec
    # Linux capability sets; an arbitrary object, FreeBSD has none.
    getter capabilities : JSON::Any?
    @[JSON::Field(key: "noNewPrivileges")]
    getter no_new_privileges : Bool?
  end

  # The `root` object.
  struct RootSpec
    include JSON::Serializable

    # The root filesystem directory, absolute or relative to the bundle.
    getter path : String
    getter? readonly : Bool = false
  end

  # One `mounts` entry.
  struct MountEntry
    include JSON::Serializable

    getter destination : String
    getter type : String?
    getter source : String?
    getter options : Array(String) = [] of String
  end

  # One hook (`path`, `args`, `env`, `timeout` in seconds).
  struct HookSpec
    include JSON::Serializable

    getter path : String
    getter args : Array(String)?
    getter env : Array(String)?
    getter timeout : Int32?
  end

  # The `hooks` object.
  class HooksSpec
    include JSON::Serializable
    include JSON::Serializable::Unmapped

    getter prestart : Array(HookSpec) = [] of HookSpec
    @[JSON::Field(key: "createRuntime")]
    getter create_runtime : Array(HookSpec) = [] of HookSpec
    @[JSON::Field(key: "createContainer")]
    getter create_container : Array(HookSpec) = [] of HookSpec
    @[JSON::Field(key: "startContainer")]
    getter start_container : Array(HookSpec) = [] of HookSpec
    getter poststart : Array(HookSpec) = [] of HookSpec
    getter poststop : Array(HookSpec) = [] of HookSpec

    def empty? : Bool
      {prestart, create_runtime, create_container, start_container, poststart, poststop}.all?(&.empty?)
    end
  end

  # `resources.memory`. Only `limit` is applied.
  class MemoryResources
    include JSON::Serializable
    include JSON::Serializable::Unmapped

    getter limit : Int64?
  end

  # `resources.cpu`. `quota` / `period` and `cpus` are applied.
  class CpuResources
    include JSON::Serializable
    include JSON::Serializable::Unmapped

    getter quota : Int64?
    getter period : UInt64?
    getter cpus : String?
    getter shares : UInt64?
    getter mems : String?
  end

  # `resources.pids`.
  class PidsResources
    include JSON::Serializable
    include JSON::Serializable::Unmapped

    getter limit : Int64?
  end

  # The `resources` object. The runtime-spec defines it for Linux
  # (`linux.resources`); `freebsd.resources` takes the same shape here.
  class Resources
    include JSON::Serializable
    include JSON::Serializable::Unmapped

    getter memory : MemoryResources?
    getter cpu : CpuResources?
    getter pids : PidsResources?
  end

  # The `linux` object, read only for its `resources`: everything else
  # (namespaces, seccomp, sysctl, ...) has no FreeBSD meaning and is
  # reported as a warning.
  class LinuxSection
    include JSON::Serializable
    include JSON::Serializable::Unmapped

    getter resources : Resources?
  end

  # `freebsd.jail`: jail(8) parameters. The runtime-spec FreeBSD section
  # and ocijail spell them in camelCase (`ip4Addr`); the jail(8) spelling
  # (`ip4.addr`) is accepted too.
  class JailSection
    include JSON::Serializable
    include JSON::Serializable::Unmapped

    # Name of the parent jail.
    getter parent : String?
    # `"inherit"` or `"new"`.
    getter host : String?
    # `"inherit"`, `"new"` or `"disable"`.
    getter ip4 : String?
    getter ip6 : String?
    @[JSON::Field(key: "ip4Addr")]
    getter ip4_addr : (Array(String) | String)?
    @[JSON::Field(key: "ip6Addr")]
    getter ip6_addr : (Array(String) | String)?
    # `"new"` or `"inherit"`.
    getter vnet : String?
    # `allow.*` permissions to grant (`"raw_sockets"`, `"mount.devfs"`).
    getter allow : Array(String) = [] of String
    getter sysvmsg : String?
    getter sysvsem : String?
    getter sysvshm : String?
    @[JSON::Field(key: "enforceStatfs")]
    getter enforce_statfs : Int32?
  end

  # One `freebsd.devices` entry: a device node to show in the container's
  # devfs, optionally with owner and mode.
  struct DeviceSpec
    include JSON::Serializable

    # The node below /dev (`"pf"`, `"bpf*"`); a leading `/dev/` is dropped.
    getter path : String
    @[JSON::Field(key: "fileMode")]
    getter file_mode : UInt32?
    getter uid : UInt32?
    getter gid : UInt32?
  end

  # `freebsd.devfs` (extension of this module): the devfs ruleset of the
  # container.
  class DevfsSection
    include JSON::Serializable

    # The ruleset to include first (default 4, `devfsrules_jail`);
    # `0` includes none.
    @[JSON::Field(key: "include")]
    getter include_ruleset : Int32 = 4
    # Rules in devfs(8) syntax (`"path 'pf' unhide"`).
    getter rules : Array(String) = [] of String
  end

  # An interface moved into the container's vnet (`freebsd.network`).
  struct NetworkInterface
    include JSON::Serializable

    getter name : String
    getter addresses : Array(String) = [] of String
    getter? up : Bool = true
  end

  # `freebsd.network` (extension of this module): a virtual network stack.
  class NetworkSection
    include JSON::Serializable

    getter interfaces : Array(NetworkInterface) = [] of NetworkInterface
    getter? loopback : Bool = true
    @[JSON::Field(key: "defaultRoute")]
    getter default_route : String?
  end

  # The `freebsd` object.
  class FreeBSDSection
    include JSON::Serializable
    include JSON::Serializable::Unmapped

    getter jail : JailSection?
    getter devices : Array(DeviceSpec) = [] of DeviceSpec
    getter devfs : DevfsSection?
    getter network : NetworkSection?
    getter resources : Resources?
  end

  # An OCI runtime-spec `config.json`.
  #
  # ```
  # config = FreeBSD::OCI::Config.from_file("/bundles/web/config.json")
  # config.oci_version # => "1.2.0"
  # config.process.try &.args
  # ```
  #
  # Unknown keys are kept in `#json_unmapped` and reported as warnings by
  # `OCI.convert`; wrong types raise `ParseError`.
  class Config
    include JSON::Serializable
    include JSON::Serializable::Unmapped

    @[JSON::Field(key: "ociVersion")]
    getter oci_version : String
    getter process : ProcessSpec?
    getter root : RootSpec?
    getter hostname : String?
    getter domainname : String?
    getter mounts : Array(MountEntry) = [] of MountEntry
    getter hooks : HooksSpec?
    getter annotations : Hash(String, String) = {} of String => String
    getter linux : LinuxSection?
    getter freebsd : FreeBSDSection?

    # Parses config.json text. Raises `ParseError` for bad JSON or a
    # field of the wrong type, `UnsupportedVersionError` for a
    # non-1.x `ociVersion`, `InvalidConfigError` for a process without
    # args.
    def self.parse(text : String) : Config
      config = begin
        from_json(text)
      rescue ex : JSON::ParseException | JSON::SerializableError
        raise ParseError.new("invalid config.json: #{ex.message}")
      end
      config.validate!
      config
    end

    # The largest config.json that is read (4 MiB: real ones are a few KiB).
    MAX_SIZE = 4 * 1024 * 1024

    # Reads and parses a config.json. It must be a regular file (a symlink,
    # FIFO or device is refused) of at most `MAX_SIZE` bytes.
    def self.from_file(path : String | Path) : Config
      text = SafeFS.read_file(nil, path.to_s, max: MAX_SIZE) ||
             raise(ParseError.new("cannot read #{path}: no such file"))
      parse(text)
    rescue ex : SafeFS::Error | File::Error
      raise ParseError.new("cannot read #{path}: #{ex.message}")
    end

    # The major version of `oci_version`, nil if it is not semver.
    def major_version : Int32?
      @oci_version.partition('.')[0].to_i?
    end

    # :nodoc:
    def validate! : Nil
      raise UnsupportedVersionError.new(@oci_version) unless major_version == SUPPORTED_MAJOR
      if proc = @process
        raise InvalidConfigError.new("process.args must have at least one element") if proc.args.empty?
        raise InvalidConfigError.new("process.cwd must be absolute: #{proc.cwd.inspect}") unless proc.cwd.starts_with?('/')
      end
      @mounts.each_with_index do |mount, index|
        raise InvalidConfigError.new("mounts[#{index}].destination must be absolute: #{mount.destination.inspect}") unless mount.destination.starts_with?('/')
      end
    end
  end
end
