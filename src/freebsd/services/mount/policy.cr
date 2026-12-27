require "./api"

module FreeBSD::Services::Mount
  # What the service may do: where it may mount (target prefixes), what a
  # nullfs may expose (source prefixes), which filesystem types, how many
  # mounts. Pure checks, no I/O. The default `Policy.new` has no target
  # prefix and denies everything.
  class Policy
    getter source_prefixes : Array(String)
    getter target_prefixes : Array(String)
    getter types : Array(String)
    getter max_mounts : Int32
    getter? noexec : Bool
    getter? linux : Bool
    getter shm_size : String

    # The filesystems of the linuxulator set, in mount order.
    LINUX_TYPES = %w[linprocfs linsysfs devfs fdescfs tmpfs]
    # Filesystem types the service can mount at all.
    KNOWN_TYPES = ["nullfs"] + LINUX_TYPES

    # The devfs ruleset of the linuxulator's `/dev`: `devfsrules_jail` of
    # /etc/defaults/devfs.rules, which jail(8) uses as well.
    DEVFS_RULESET = 4

    PATH_CHARS  = /\A[A-Za-z0-9._+@=,:-]+\z/
    MAX_PATH    = 1024
    LINUX_ROOT  = "compat/linux"
    SIZE_FORMAT = /\A[1-9][0-9]{0,9}[kKmMgG]?\z/

    # *source_prefixes*: absolute directories a nullfs source must lie
    # strictly below. *target_prefixes*: the same for every mount point.
    # *types*: what may be mounted (`nullfs`, and for `linux` the five
    # linuxulator types). *noexec*: also mount everything `noexec` (nosuid is
    # always on). *linux*: allows the `linux` command. *shm_size*: size of
    # the `/dev/shm` tmpfs.
    def initialize(@source_prefixes : Array(String) = [] of String, @target_prefixes : Array(String) = [] of String,
                   @types : Array(String) = [] of String, @max_mounts : Int32 = 0, @noexec : Bool = false,
                   @linux : Bool = false, @shm_size : String = "64m")
      @source_prefixes.each { |prefix| Policy.prefix!(prefix, "source prefix") }
      @target_prefixes.each { |prefix| Policy.prefix!(prefix, "target prefix") }
      raise ArgumentError.new("negative max_mounts") if @max_mounts < 0
      @types.each { |type| raise ArgumentError.new("unknown filesystem type #{type.inspect}") unless KNOWN_TYPES.includes?(type) }
      raise ArgumentError.new("invalid shm_size #{@shm_size.inspect}") unless SIZE_FORMAT.matches?(@shm_size)
      if @linux && !LINUX_TYPES.all? { |type| @types.includes?(type) }
        raise ArgumentError.new("linux needs the types #{LINUX_TYPES.join(", ")}")
      end
    end

    # A prefix as the operator writes it: absolute, normalised, not `/`.
    def self.prefix!(value : String, what : String) : String
      raise ArgumentError.new("#{what} #{value.inspect} is not a clean absolute path") unless clean?(value) && value != "/"
      value
    end

    # *value* is an absolute path made of plain components: no `.`, `..`,
    # empty component, trailing slash, control or unusual character.
    def self.clean?(value : String) : Bool
      return false if value.bytesize > MAX_PATH || !value.starts_with?('/')
      return true if value == "/"
      value[1..].split('/', remove_empty: false).all? { |part| !part.empty? && part != "." && part != ".." && PATH_CHARS.matches?(part) }
    end

    def configured? : Bool
      !@target_prefixes.empty?
    end

    # Whether *type* may be mounted.
    def allows?(type : String) : Bool
      @types.includes?(type)
    end

    # *path* as a mount point: clean and strictly below a target prefix.
    def target!(path : String) : String
      raise Api::Denied.new(reason: "unconfigured") unless configured?
      raise Api::Invalid.new(reason: "target") unless Policy.clean?(path) && below?(path, @target_prefixes)
      path
    end

    # *path* as a nullfs source: clean and strictly below a source prefix.
    def source!(path : String) : String
      raise Api::Invalid.new(reason: "source") unless Policy.clean?(path) && below?(path, @source_prefixes)
      path
    end

    # *path* as the root of a search: clean, and at or below a target prefix.
    def under!(path : String) : String
      raise Api::Denied.new(reason: "unconfigured") unless configured?
      raise Api::Invalid.new(reason: "under") unless Policy.clean?(path) && (below?(path, @target_prefixes) || @target_prefixes.includes?(path))
      path
    end

    # The mount points of the linuxulator set below jail *root*, with their
    # type, in mount order.
    def linux_targets(root : String) : Array({String, String})
      base = "#{root}/#{LINUX_ROOT}"
      [{"linprocfs", "#{base}/proc"}, {"linsysfs", "#{base}/sys"}, {"devfs", "#{base}/dev"},
       {"fdescfs", "#{base}/dev/fd"}, {"tmpfs", "#{base}/dev/shm"}]
    end

    # Whether *path* is *anything* below *prefixes* (component-wise).
    def below?(path : String, prefixes : Array(String)) : Bool
      prefixes.any? { |prefix| path.starts_with?("#{prefix}/") }
    end

    # Whether a live mount at *target* of *type* from *source* is one the
    # service owns.
    def owns?(target : String, type : String, source : String) : Bool
      return false unless allows?(type) && configured?
      return false unless below?(target, @target_prefixes)
      type != "nullfs" || below?(source, @source_prefixes)
    end
  end
end
