module FreeBSD::Mount
  # A filesystem to mount: type, mount point, source and options, built by
  # the constructors (`Spec.nullfs`, `.tmpfs`, `.devfs`, …) and refined in
  # their block.
  #
  # ```
  # spec = FreeBSD::Mount::Spec.nullfs("/usr/src", "/jails/build/usr/src") do
  #   read_only
  #   nosuid
  # end
  # spec.mount # => FreeBSD::Mount::MountPoint
  # ```
  #
  # Directives that exist for every filesystem: `read_only`, `nosuid`,
  # `noexec`, `noatime`, `nosymfollow`, `synchronous`, `async`, `union`,
  # `nocover` (refuse to mount over another mount), `emptydir` (only on an
  # empty directory), and `option name, value` for anything the filesystem
  # itself understands (what `mount -o` would pass).
  class Spec
    # The filesystem type (`"nullfs"`).
    getter type : String
    # The mount point.
    getter path : String
    # What to mount (a directory for nullfs, a device, or a name).
    getter from : String?
    getter flags = Flags::None
    getter options = [] of {String, String?}

    # Names nmount(2) uses for its own parameters; `option` refuses them so a
    # caller-supplied option cannot override the type, the mount point or
    # the source the spec was built with.
    RESERVED_OPTIONS = ["fstype", "fspath", "from", "target", "errmsg"]

    # Filesystems whose `from` is a directory: it must be absolute, or the
    # kernel resolves it against the working directory of the process.
    DIRECTORY_SOURCES = ["nullfs", "unionfs"]

    def initialize(type : String | Symbol, path : String | Path, from : String | Path? = nil)
      @type = Spec.check_text!(type.to_s, "filesystem type")
      @path = Spec.check_text!(path.to_s, "mount point")
      @from = from.try { |value| Spec.check_text!(value.to_s, "mount source") }
      raise ArgumentError.new("mount point must be an absolute path: #{@path.inspect}") unless @path.starts_with?('/')
      raise ArgumentError.new("filesystem type must not be empty") if @type.empty?
      if (source = @from) && DIRECTORY_SOURCES.includes?(@type) && !source.starts_with?('/')
        raise ArgumentError.new("#{@type} source must be an absolute path: #{source.inspect}")
      end
    end

    # :nodoc:
    # Raises `ArgumentError` for a NUL byte: the kernel would read the string
    # only up to it, so what was checked is not what is mounted.
    def self.check_text!(value : String, what : String) : String
      raise ArgumentError.new("#{what} contains a NUL byte") if value.byte_index(0_u8)
      value
    end

    # nullfs(5): `from` (a directory) appears again at `path`.
    def self.nullfs(from : String | Path, path : String | Path, *, read_only : Bool = false) : Spec
      spec = new("nullfs", path, from)
      spec.read_only if read_only
      spec
    end

    # :ditto:
    def self.nullfs(from : String | Path, path : String | Path, *, read_only : Bool = false, &) : Spec
      spec = nullfs(from, path, read_only: read_only)
      with spec yield spec
      spec
    end

    # tmpfs(5): a memory filesystem. `size` in bytes or with a unit
    # (`"512m"`), `mode` of its root directory (default 0o777 | sticky by
    # the kernel), `uid` / `gid` owning it, `inodes` the file limit.
    def self.tmpfs(path : String | Path, *, size : Int | String? = nil, mode : Int? = nil,
                   uid : Int? = nil, gid : Int? = nil, inodes : Int? = nil) : Spec
      spec = new("tmpfs", path, "tmpfs")
      spec.option("size", size.to_s) if size
      spec.option("mode", mode.to_s(8)) if mode
      spec.option("uid", uid.to_s) if uid
      spec.option("gid", gid.to_s) if gid
      spec.option("inodes", inodes.to_s) if inodes
      spec
    end

    # :ditto:
    def self.tmpfs(path : String | Path, *, size : Int | String? = nil, mode : Int? = nil,
                   uid : Int? = nil, gid : Int? = nil, inodes : Int? = nil, &) : Spec
      spec = tmpfs(path, size: size, mode: mode, uid: uid, gid: gid, inodes: inodes)
      with spec yield spec
      spec
    end

    # devfs(5): device nodes, filtered by devfs ruleset `ruleset`
    # (devfs.rules(5); jails usually use 4, `devfsrules_jail`).
    def self.devfs(path : String | Path, *, ruleset : Int? = nil) : Spec
      spec = new("devfs", path, "devfs")
      spec.option("ruleset", ruleset.to_s) if ruleset
      spec
    end

    # :ditto:
    def self.devfs(path : String | Path, *, ruleset : Int? = nil, &) : Spec
      spec = devfs(path, ruleset: ruleset)
      with spec yield spec
      spec
    end

    # procfs(5).
    def self.procfs(path : String | Path) : Spec
      new("procfs", path, "procfs")
    end

    # fdescfs(5) (`/dev/fd`).
    def self.fdescfs(path : String | Path) : Spec
      new("fdescfs", path, "fdescfs")
    end

    # Mounts it and returns the new mount point.
    def mount : MountPoint
      Mount.mount(self)
    end

    # The same spec mounted somewhere else (used for jails, whose mount
    # points are relative to the jail root).
    def relocate(path : String | Path) : Spec
      spec = Spec.new(@type, path, @from)
      spec.flags_and_options_from(self)
      spec
    end

    protected def flags_and_options_from(other : Spec) : Nil
      @flags = other.flags
      @options = other.options.dup
    end

    # --- directives -------------------------------------------------------

    def read_only(value : Bool = true) : self
      flag(Flags::ReadOnly, value)
    end

    def nosuid(value : Bool = true) : self
      flag(Flags::NoSuid, value)
    end

    def noexec(value : Bool = true) : self
      flag(Flags::NoExec, value)
    end

    def noatime(value : Bool = true) : self
      flag(Flags::NoAtime, value)
    end

    def nosymfollow(value : Bool = true) : self
      flag(Flags::NoSymFollow, value)
    end

    def synchronous(value : Bool = true) : self
      flag(Flags::Synchronous, value)
    end

    def async(value : Bool = true) : self
      flag(Flags::Async, value)
    end

    # Mount below what is already there (union mount).
    def union(value : Bool = true) : self
      flag(Flags::Union, value)
    end

    # The flags for content you do not trust (a user-writable directory
    # nullfs-mounted into a jail, a disk image): `nosuid`, `noexec` and
    # `nosymfollow`. Nothing sets these by default; call it, or the three
    # directives, yourself.
    def untrusted : self
      nosuid.noexec.nosymfollow
    end

    # Refuse to mount over another mount point.
    def nocover : self
      option("nocover")
    end

    # Refuse to mount on a directory that is not empty.
    def emptydir : self
      option("emptydir")
    end

    # Any option of the filesystem, as `mount -o name=value` would pass it.
    # `nil` passes the name alone. A later setting of the same name
    # replaces the earlier one.
    def option(name : String, value : String | Int? = nil) : self
      Spec.check_text!(name, "option name")
      raise ArgumentError.new("option name must not be empty") if name.empty?
      if RESERVED_OPTIONS.includes?(name)
        raise ArgumentError.new("option #{name.inspect} is set by the spec itself and cannot be overridden")
      end
      Spec.check_text!(value.to_s, "option value") if value
      @options.reject! { |key, _| key == name }
      @options << {name, value.try(&.to_s)}
      self
    end

    # The nmount(2) name/value pairs, without `errmsg`.
    def to_iov_pairs : Array({String, String?})
      pairs = [{"fstype", @type}, {"fspath", @path}] of {String, String?}
      if from = @from
        # mount_nullfs(8) passes the source as "target"
        pairs << {@type == "nullfs" ? "target" : "from", from}
      end
      pairs.concat(@options)
    end

    def to_s(io : IO) : Nil
      io << (@from || @type) << " on " << @path << " (" << @type
      io << ", read-only" if @flags.read_only?
      io << ')'
    end

    private def flag(flag : Flags, value : Bool) : self
      @flags = value ? (@flags | flag) : (@flags & ~flag)
      self
    end
  end
end
