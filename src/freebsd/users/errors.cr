module FreeBSD::Users
  # Base class for all user and group management failures.
  class Error < Exception
    # The operation that failed (`"pw_lock"`, `"add_user"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      case errno
      when Errno::ENOENT               then NotFoundError.new(op, text, errno)
      when Errno::EEXIST               then ExistsError.new(op, text, errno)
      when Errno::EACCES, Errno::EPERM then PermissionError.new(op, "#{text} (needs root)", errno)
      when Errno::EWOULDBLOCK          then LockedError.new(op, "#{text} (another process is editing the file)", errno)
      when Errno::EINVAL               then InvalidError.new(op, text, errno)
      else                                  SystemError.new(op, text, errno)
      end
    end
  end

  # The user, group or login class does not exist, or the file is missing.
  class NotFoundError < Error; end

  # A user or group of that name or id exists already.
  class ExistsError < Error; end

  # Not allowed to read or write the files (needs root, or ownership of
  # the prefix).
  class PermissionError < Error; end

  # master.passwd or group is locked by another process (`vipw`, `pw`).
  # Retry later.
  class LockedError < Error; end

  # An argument does not form a valid record: a bad name, a field with
  # `:` or a newline, an id out of range, a malformed line.
  class InvalidError < Error; end

  # `pwd_mkdb(8)` failed to rebuild the password databases. The master
  # file was not replaced.
  class DatabaseError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/users` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize
      super("users", "FreeBSD::Users requires FreeBSD")
    end
  end
end
