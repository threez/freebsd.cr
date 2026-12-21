class FreeBSD::Inotify
  # Base class for all inotify failures.
  class Error < Exception
    # The operation that failed (`"inotify_init1"`, `"inotify_add_watch"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      # ENOTCAPABLE (93) and ECAPMODE (94) are not in Crystal's Errno.
      if {{ flag?(:freebsd) }} && (errno.value == 93 || errno.value == 94)
        return CapabilityError.new(op, text, errno)
      end
      case errno
      when Errno::ENOENT                               then NotFoundError.new(op, text, errno)
      when Errno::ENOTDIR                              then NotDirectoryError.new(op, text, errno)
      when Errno::EEXIST                               then AlreadyWatchedError.new(op, text, errno)
      when Errno::EACCES, Errno::EPERM                 then PermissionError.new(op, text, errno)
      when Errno::EMFILE, Errno::ENFILE, Errno::ENOSPC then LimitError.new(op, text, errno)
      when Errno::EBADF                                then ClosedError.new(op, text, errno)
      when Errno::EINVAL                               then InvalidError.new(op, text, errno)
      else                                                  SystemError.new(op, text, errno)
      end
    end
  end

  # The path does not exist.
  class NotFoundError < Error; end

  # `Mask::OnlyDir` was given and the path is not a directory (or a
  # directory descriptor is not one).
  class NotDirectoryError < Error; end

  # `Mask::MaskCreate` was given and the object is watched already.
  class AlreadyWatchedError < Error; end

  # No permission to read the path.
  class PermissionError < Error; end

  # A limit was hit: descriptors, `vfs.inotify.max_user_instances` or
  # `vfs.inotify.max_user_watches`.
  class LimitError < Error; end

  # The inotify descriptor is closed, or a directory descriptor is not open.
  class ClosedError < Error; end

  # An invalid argument: an unknown flag, an empty mask, or a watch
  # descriptor that is not (or no longer) registered.
  class InvalidError < Error; end

  # Capability mode forbids the call (ECAPMODE), or the descriptor lacks
  # a right (ENOTCAPABLE): `lookup` and `inotify_add` on the directory.
  class CapabilityError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/inotify` is used on a platform it does not
  # support.
  class UnsupportedPlatformError < Error
    def initialize
      super("inotify", "FreeBSD::Inotify requires FreeBSD 15")
    end
  end
end
