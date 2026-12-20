module FreeBSD::ACL
  # Base class for all ACL failures.
  class Error < Exception
    # The call that failed (`"acl_get_file"`, `"acl_set_file"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      case errno
      when Errno::ENOENT, Errno::ENOTDIR then NotFoundError.new(op, text, errno)
      when Errno::EPERM, Errno::EACCES   then PermissionError.new(op, "#{text} (setting an ACL needs ownership of the file or root)", errno)
      when Errno::EROFS                  then ReadOnlyError.new(op, text, errno)
      when Errno::EOPNOTSUPP             then NotSupportedError.new(op, "#{text} (ACLs of that type are not enabled on the file system)", errno)
      when Errno::EINVAL                 then InvalidError.new(op, text, errno)
      else                                    SystemError.new(op, text, errno)
      end
    end
  end

  # The file does not exist.
  class NotFoundError < Error; end

  # Not the owner of the file, and not root.
  class PermissionError < Error; end

  # The file system is mounted read-only.
  class ReadOnlyError < Error; end

  # The file system keeps no ACL of that type: a POSIX.1e ACL on a ZFS file,
  # an NFSv4 ACL on UFS, or ACLs not enabled on the mount.
  class NotSupportedError < Error; end

  # The ACL is malformed (a text that does not parse, entries the kernel
  # refuses, a POSIX.1e ACL without the required entries), or the
  # argument is wrong for this file.
  class InvalidError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/acl` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize
      super("acl", "FreeBSD::ACL requires FreeBSD")
    end
  end
end
