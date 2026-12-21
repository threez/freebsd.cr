require "../safe_fs"

lib LibReleaseFiles
  fun geteuid : UInt32
end

module FreeBSD::Release
  # Descriptor-based file handling for the downloader: the download is
  # written, hashed and handed on through one descriptor, and the names in
  # the (possibly shared) download directory are only used for `openat(2)`,
  # `renameat(2)` and `unlinkat(2)` relative to a directory descriptor, never
  # followed. See THREAT.md (CORE-7, PKG-3, PKG-4).
  #
  # :nodoc:
  module Files
    PART_MODE =  0o600
    O_RDWR    = 0x0002

    def self.identity_of?(stat : LibC::Stat, identity : Identity) : Bool
      Identity.of(stat) == identity
    end

    # What *name* in *dir* is, as an identity to compare descriptors with.
    record Identity, device : UInt64, inode : UInt64 do
      def self.of(stat : LibC::Stat) : Identity
        new(stat.st_dev.to_u64, stat.st_ino.to_u64)
      end
    end

    def self.identity(file : IO::FileDescriptor) : Identity
      stat = uninitialized LibC::Stat
      raise IO::Error.new("fstat failed") if LibC.fstat(file.fd, pointerof(stat)) != 0
      Identity.of(stat)
    end

    # *name* must be one plain file name: not empty, no `/`, not `.` or
    # `..`, no NUL. Raises `ArgumentError`.
    def self.check_name!(name : String) : String
      if name.empty? || name.includes?('/') || name.includes?('\0') || name.in?(".", "..")
        raise ArgumentError.new("not a plain file name: #{name.inspect}")
      end
      name
    end

    # Opens *path* read-only without following a symlink in the last
    # component. nil when it is missing, a symlink or not a regular file.
    def self.open_regular(path : String, follow_symlinks : Bool = false) : IO::FileDescriptor?
      SafeFS.check_string!(path)
      flags = SafeFS::O_RDONLY | SafeFS::O_NONBLOCK | SafeFS::O_NOCTTY | SafeFS::O_CLOEXEC
      flags |= SafeFS::O_NOFOLLOW unless follow_symlinks
      fd = SafeFS::LibSafeFS.openat(SafeFS::AT_FDCWD, path, flags)
      return if fd < 0
      wrap_regular(fd)
    end

    # Like `open_regular`, relative to the directory descriptor *dir*.
    def self.open_regular(dir : Int32, name : String) : IO::FileDescriptor?
      fd = SafeFS::LibSafeFS.openat(dir, name,
        SafeFS::O_RDONLY | SafeFS::O_NOFOLLOW | SafeFS::O_NONBLOCK | SafeFS::O_NOCTTY | SafeFS::O_CLOEXEC)
      return if fd < 0
      wrap_regular(fd)
    end

    private def self.wrap_regular(fd : Int32) : IO::FileDescriptor?
      stat = uninitialized LibC::Stat
      if LibC.fstat(fd, pointerof(stat)) != 0 || !SafeFS.regular?(stat)
        LibC.close(fd)
        return
      end
      blocking(fd)
    end

    # Back to a blocking descriptor (it was opened non-blocking so that a
    # FIFO cannot hang the open).
    private def self.blocking(fd : Int32) : IO::FileDescriptor
      flags = LibC.fcntl(fd, LibC::F_GETFL)
      LibC.fcntl(fd, LibC::F_SETFL, flags & ~SafeFS::O_NONBLOCK) if flags >= 0
      IO::FileDescriptor.new(fd)
    end

    # The `.part` file *name* in *dir*, read and write, and the bytes it
    # already holds. An existing part is only trusted when *resume* is set
    # and it is a regular file we own that nobody else can write; anything
    # else (a symlink, someone else's file, a FIFO) is unlinked (never
    # followed) and a fresh file created with `O_EXCL`, mode 0600. A race on
    # the name makes the exclusive create fail: `DownloadError`.
    def self.open_part(dir : Int32, name : String, resume : Bool, url : String) : {IO::FileDescriptor, Int64}
      if resume
        fd = SafeFS::LibSafeFS.openat(dir, name,
          O_RDWR | SafeFS::O_NOFOLLOW | SafeFS::O_NONBLOCK | SafeFS::O_NOCTTY | SafeFS::O_CLOEXEC)
        if fd >= 0
          stat = uninitialized LibC::Stat
          if LibC.fstat(fd, pointerof(stat)) == 0 && SafeFS.regular?(stat) &&
             stat.st_uid == LibReleaseFiles.geteuid && (stat.st_mode & 0o022) == 0 && stat.st_nlink == 1
            file = blocking(fd)
            file.seek(0, IO::Seek::End)
            return {file, stat.st_size.to_i64}
          end
          LibC.close(fd)
        end
      end
      if SafeFS::LibSafeFS.unlinkat(dir, name, 0) != 0 && !Errno.value.enoent?
        raise DownloadError.new("cannot remove #{name}: #{Errno.value.message}", url)
      end
      fd = SafeFS::LibSafeFS.openat(dir, name,
        O_RDWR | SafeFS::O_CREAT | SafeFS::O_EXCL | SafeFS::O_NOFOLLOW | SafeFS::O_NOCTTY | SafeFS::O_CLOEXEC, PART_MODE)
      raise DownloadError.new("cannot create #{name}: #{Errno.value.message}", url) if fd < 0
      {IO::FileDescriptor.new(fd), 0_i64}
    end

    def self.truncate(file : IO::FileDescriptor) : Nil
      raise IO::Error.new("ftruncate failed") if LibC.ftruncate(file.fd, 0) != 0
      file.seek(0)
    end

    # Opens a destination for `Image#extract`: a file (created 0600, then
    # truncated) or a device node, without following a symlink in the last
    # component unless *follow_symlinks*.
    def self.open_destination(path : String, follow_symlinks : Bool) : IO::FileDescriptor
      SafeFS.check_string!(path, "destination")
      flags = SafeFS::O_WRONLY | SafeFS::O_CREAT | SafeFS::O_NOCTTY | SafeFS::O_CLOEXEC
      flags |= SafeFS::O_NOFOLLOW unless follow_symlinks
      fd = SafeFS::LibSafeFS.openat(SafeFS::AT_FDCWD, path, flags, PART_MODE)
      if fd < 0
        errno = Errno.value
        if SafeFS.symlink_errno?(errno)
          raise IO::Error.new("#{path.inspect} is a symlink (pass follow_symlinks: true to write through it)")
        end
        raise File::Error.from_os_error("Error opening file", errno, file: path)
      end
      stat = uninitialized LibC::Stat
      if LibC.fstat(fd, pointerof(stat)) == 0 && SafeFS.regular?(stat)
        LibC.ftruncate(fd, 0)
      end
      IO::FileDescriptor.new(fd)
    end
  end
end
