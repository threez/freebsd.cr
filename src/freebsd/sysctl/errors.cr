module FreeBSD::Sysctl
  # Base class for all sysctl failures.
  class Error < Exception
    # The operation that failed (`"sysctl"`, `"name2oid"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      case errno
      when Errno::ENOENT     then NotFoundError.new(op, text, errno)
      when Errno::EPERM      then PermissionError.new(op, text, errno)
      when Errno::EACCES     then PermissionError.new(op, text, errno)
      when Errno::EINVAL     then InvalidError.new(op, text, errno)
      when Errno::EISDIR     then InvalidError.new(op, "#{text} (a node, not a value)", errno)
      when Errno::EOPNOTSUPP then InvalidError.new(op, text, errno)
      else                        SystemError.new(op, text, errno)
      end
    end
  end

  # No such OID (ENOENT), e.g. a misspelled name or an unloaded module.
  class NotFoundError < Error; end

  # Not allowed: writing without root, or an OID a jail may not change.
  class PermissionError < Error; end

  # A value of the wrong kind or out of range, or an OID that cannot be
  # read or written that way (a node, a read-only OID, a boot-time tunable).
  class InvalidError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/sysctl` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize
      super("sysctl", "FreeBSD::Sysctl requires FreeBSD")
    end
  end
end
