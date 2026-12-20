module FreeBSD::ExtAttr
  # Base class for all extended attribute failures.
  class Error < Exception
    # The call that failed (`"extattr_get_file"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # ENOATTR (87), which Crystal's Errno does not name: no such attribute.
    ENOATTR = 87

    # :nodoc:
    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      return NoAttributeError.new(op, text, errno) if errno.value == ENOATTR
      case errno
      when Errno::ENOENT, Errno::ENOTDIR             then NotFoundError.new(op, text, errno)
      when Errno::EPERM, Errno::EACCES               then PermissionError.new(op, "#{text} (the system namespace needs root; user attributes need access to the file)", errno)
      when Errno::EROFS                              then ReadOnlyError.new(op, text, errno)
      when Errno::EOPNOTSUPP                         then NotSupportedError.new(op, "#{text} (the file system keeps no such attributes)", errno)
      when Errno::ENAMETOOLONG, Errno::EINVAL        then InvalidError.new(op, text, errno)
      when Errno::E2BIG, Errno::ENOSPC, Errno::EFBIG then TooBigError.new(op, text, errno)
      else                                                SystemError.new(op, text, errno)
      end
    end
  end

  # The file does not exist.
  class NotFoundError < Error; end

  # The file has no attribute of that name (ENOATTR).
  class NoAttributeError < Error; end

  # No access: the `system` namespace is root's, and the `user` namespace
  # needs read or write access to the file.
  class PermissionError < Error; end

  # The file system is mounted read-only.
  class ReadOnlyError < Error; end

  # The file system (or the file type, e.g. a symlink for `user`) keeps no
  # extended attributes in that namespace.
  class NotSupportedError < Error; end

  # A name that is empty, contains `/` or NUL, or is too long (255).
  class InvalidError < Error; end

  # The value is too large for the file system, or the disk is full.
  class TooBigError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/ext_attr` is used on a platform it does not
  # support.
  class UnsupportedPlatformError < Error
    def initialize
      super("ext_attr", "FreeBSD::ExtAttr requires FreeBSD")
    end
  end
end
