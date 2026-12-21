require "../mount"
require "./spec"

# Mounts for the jail spec (`mount`, `mount_tmpfs`, `mount_devfs`, ...). Opt-in: `require "freebsd/jail/mount"`.
class FreeBSD::Jail::Spec
  getter mounts = [] of Mount::Spec
  @devfs_default_mounts = Set(Int32).new
  @before_mount : Proc(String, Nil)? = nil

  # Mounts directory `from` of the host into the jail at `at` (default: the
  # same path) with nullfs(5), before the jail is created:
  # `mount "/usr/src", read_only: true`, `mount "/data/web", at: "/var/db"`.
  def mount(from : String | Path, at : String | Path? = nil, *, read_only : Bool = false) : self
    mount(Mount::Spec.nullfs(from, at || from, read_only: read_only))
  end

  # :ditto:
  def mount(from : String | Path, at : String | Path? = nil, *, read_only : Bool = false, &) : self
    spec = Mount::Spec.nullfs(from, at || from, read_only: read_only)
    with spec yield spec
    mount(spec)
  end

  # Mounts any `Mount::Spec`; its path is taken inside the jail.
  #
  # The path must not contain a `..` component or a NUL byte: it is joined to
  # the jail's `path` and handed to nmount(2), which follows `..`, so
  # `at: "/../../etc"` would mount over the host's `/etc`. `ArgumentError`
  # otherwise.
  def mount(spec : Mount::Spec) : self
    Spec.check_mount_path!(spec.path)
    @mounts << spec
    self
  end

  # :nodoc:
  def self.check_mount_path!(path : String) : String
    if path.empty? || path.byte_index(0_u8) || path.split('/').includes?("..")
      raise ArgumentError.new("mount path must not be empty or contain NUL or '..': #{path.inspect}")
    end
    path
  end

  # Runs *block* with the host path of each mount right before it is
  # mounted (and before the jail exists). Use it to verify or create the
  # mount point at the last moment (`OCI::Runtime` walks it with
  # descriptors and refuses symlinks). An exception aborts `create`, which
  # unmounts what was mounted so far.
  def before_mount(&block : String ->) : self
    @before_mount = block
    self
  end

  # Mounts a tmpfs(5) inside the jail (see `Mount::Spec.tmpfs`).
  def mount_tmpfs(at : String | Path = "/tmp", *, size : Int | String? = nil, mode : Int? = 0o1777,
                  uid : Int? = nil, gid : Int? = nil, inodes : Int? = nil) : self
    mount(Mount::Spec.tmpfs(at, size: size, mode: mode, uid: uid, gid: gid, inodes: inodes))
  end

  # Mounts devfs(5) inside the jail, filtered by devfs ruleset `ruleset`.
  # Without one it uses the ruleset of `devfs_rules`, else the
  # `devfs_ruleset` parameter, else 4 (`devfsrules_jail`), like jail(8)'s
  # `mount.devfs`. `ruleset: 0` mounts it unfiltered.
  def mount_devfs(at : String | Path = "/dev", *, ruleset : Int? = nil) : self
    @devfs_default_mounts << @mounts.size if ruleset.nil?
    mount(Mount::Spec.devfs(at, ruleset: ruleset.try { |number| number.zero? ? nil : number }))
  end

  # Mounts procfs(5) inside the jail.
  def mount_procfs(at : String | Path = "/proc") : self
    mount(Mount::Spec.procfs(at))
  end

  # Mounts fdescfs(5) inside the jail.
  def mount_fdescfs(at : String | Path = "/dev/fd") : self
    mount(Mount::Spec.fdescfs(at))
  end

  # The mounts with their paths on the host, below the jail's `path`.
  def host_mounts : Array(Mount::Spec)
    return [] of Mount::Spec if @mounts.empty?
    root = self["path"] || raise ArgumentError.new("a jail with mounts needs a path")
    @mounts.map_with_index do |spec, index|
      Spec.check_mount_path!(spec.path)
      host = spec.relocate(Path[root].join(spec.path.lchop('/')).to_s)
      host.option("ruleset", default_devfs_ruleset) if @devfs_default_mounts.includes?(index)
      host
    end
  end

  # Unmounts this spec's filesystems (innermost first), skipping those that
  # are not mounted. `Jail.with` does this itself; call it after removing a
  # persistent jail created from the spec.
  def unmount : Nil
    host_mounts.reverse_each do |spec|
      next unless Mount.mounted?(spec.path)
      Mount.unmount(spec.path, busy_timeout: 2.seconds)
    end
  end

  # Mounts every filesystem in order; on failure unmounts the ones already
  # mounted and raises.
  private def mount_all : Array(Mount::Spec)
    done = [] of Mount::Spec
    host_mounts.each do |spec|
      @before_mount.try &.call(spec.path)
      spec.mount
      done << spec
    end
    done
  rescue ex
    done.try &.reverse_each { |spec| Mount.unmount(spec.path, busy_timeout: 2.seconds) rescue nil }
    raise ex
  end

  private def default_devfs_ruleset : Int32
    self["devfs_ruleset"].try(&.to_i?) || 4
  end

  private def prepare(undo : Array(Proc(Nil))) : Nil
    previous_def
    mounted = mount_all
    undo << -> { mounted.reverse_each { |spec| Mount.unmount(spec.path, busy_timeout: 2.seconds) rescue nil } }
  end

  private def release : Nil
    unmount
    previous_def
  end
end
