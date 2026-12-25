module FreeBSD::Mount
  # Mount flags as statfs(2) reports them (`MNT_*`).
  @[Flags]
  enum Flags : UInt64
    ReadOnly    = 0x0000000000000001
    Synchronous = 0x0000000000000002
    NoExec      = 0x0000000000000004
    NoSuid      = 0x0000000000000008
    NFSv4ACLs   = 0x0000000000000010
    Union       = 0x0000000000000020
    Async       = 0x0000000000000040
    Exported    = 0x0000000000000100
    Local       = 0x0000000000001000
    Quota       = 0x0000000000002000
    RootFS      = 0x0000000000004000
    User        = 0x0000000000008000
    SuidDir     = 0x0000000000100000
    SoftDep     = 0x0000000000200000
    NoSymFollow = 0x0000000000400000
    Ignore      = 0x0000000000800000
    GJournal    = 0x0000000002000000
    MultiLabel  = 0x0000000004000000
    ACLs        = 0x0000000008000000
    NoAtime     = 0x0000000010000000
    NoClusterR  = 0x0000000040000000
    NoClusterW  = 0x0000000080000000
    Suj         = 0x0000000100000000
    Automounted = 0x0000000200000000
    Untrusted   = 0x0000000800000000
    NamedAttr   = 0x0000020000000000

    # The flags a remount (`MountPoint#remount`) carries over.
    UPDATABLE = NoSuid | NoExec | Synchronous | Async | NoAtime | NoSymFollow | Union
  end

  # :nodoc:
  MNT_UPDATE = 0x10000
  # :nodoc:
  MNT_FORCE = 0x80000
  # :nodoc:
  MNT_BYFSID = 0x8000000

  # A mounted filesystem, as statfs(2) / getfsstat(2) describe it. Obtained
  # from `Mount.all`, `Mount.find`, `Mount.of` or by mounting.
  #
  # ```
  # root = FreeBSD::Mount.of("/")
  # root.type            # => "zfs"
  # root.from            # => "zroot/ROOT/default"
  # root.path            # => "/"
  # root.read_only?      # => false
  # root.available_bytes # => 52345012224
  # ```
  struct MountPoint
    # The filesystem type (`"ufs"`, `"zfs"`, `"nullfs"`, `"tmpfs"`, …).
    getter type : String
    # What is mounted: a device, dataset, directory (nullfs) or a name.
    getter from : String
    # The directory it is mounted on.
    getter path : String
    getter flags : Flags
    # The filesystem id (`f_fsid`).
    getter fsid : {Int32, Int32}
    # The uid that mounted it.
    getter owner : UInt32
    # Fragment size, in bytes.
    getter block_size : UInt64
    getter blocks : UInt64
    getter blocks_free : UInt64
    # Free blocks for unprivileged users.
    getter blocks_available : Int64
    getter files : UInt64
    getter files_free : Int64

    def initialize(@type, @from, @path, @flags, @fsid = {0, 0}, @owner = 0_u32, @block_size = 0_u64,
                   @blocks = 0_u64, @blocks_free = 0_u64, @blocks_available = 0_i64,
                   @files = 0_u64, @files_free = 0_i64)
    end

    {% if flag?(:freebsd) %}
      # :nodoc:
      def self.from_statfs(sfs : LibMount::Statfs) : MountPoint
        new(
          type: String.new(sfs.f_fstypename.to_unsafe),
          from: String.new(sfs.f_mntfromname.to_unsafe),
          path: String.new(sfs.f_mntonname.to_unsafe),
          flags: Flags.new(sfs.f_flags),
          fsid: {sfs.f_fsid.val[0], sfs.f_fsid.val[1]},
          owner: sfs.f_owner,
          block_size: sfs.f_bsize,
          blocks: sfs.f_blocks,
          blocks_free: sfs.f_bfree,
          blocks_available: sfs.f_bavail,
          files: sfs.f_files,
          files_free: sfs.f_ffree,
        )
      end
    {% end %}

    def read_only? : Bool
      @flags.read_only?
    end

    def local? : Bool
      @flags.local?
    end

    def total_bytes : UInt64
      @blocks &* @block_size
    end

    def free_bytes : UInt64
      @blocks_free &* @block_size
    end

    # Free space for unprivileged users (can be negative on UFS when root
    # used the reserve).
    def available_bytes : Int64
      @blocks_available &* @block_size.to_i64
    end

    # Unmounts it (see `Mount.unmount`).
    def unmount(*, force : Bool = false) : Nil
      Mount.unmount(@path, force: force)
    end

    # Unmounts this file system by its `fsid`, wherever it is mounted now
    # (`MNT_BYFSID`). The path is not looked up, so a directory above it that
    # was moved or replaced by a symlink cannot lead to another file system.
    # Raises `NotFoundError` when it is not mounted any more.
    def unmount_by_fsid(*, force : Bool = false) : Nil
      Mount.unmount_by_fsid(@fsid, force: force)
    end

    # Remounts it read-only or read-write (`mount -u -o ro|rw`), keeping its
    # other flags, and returns the new state. The filesystem must support
    # updates (ufs, tmpfs, zfs do); nullfs raises `NotSupportedError`:
    # unmount it and mount it again instead.
    def remount(*, read_only : Bool) : MountPoint
      flags = (@flags & Flags::UPDATABLE)
      flags |= Flags::ReadOnly if read_only
      Mount.nmount([{"fstype", @type}, {"fspath", @path}, {read_only ? "ro" : "noro", nil}] of {String, String?},
        flags.value.to_i32! | MNT_UPDATE, @path)
      Mount.find(@path) || raise NotFoundError.new("statfs", "#{@path} is no longer mounted")
    end

    def to_s(io : IO) : Nil
      io << @from << " on " << @path << " (" << @type
      io << ", read-only" if read_only?
      io << ')'
    end
  end
end
