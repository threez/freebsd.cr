module FreeBSD::Kenv
  # Base class for all kenv failures.
  class Error < Exception
    # The operation that failed (`"get"`, `"set"`, `"unset"`, `"dump"`).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "kenv #{op}#{subject.empty? ? "" : " " + subject}: #{errno.message}"
      case errno
      when Errno::ENOENT       then NotFoundError.new(op, text, errno)
      when Errno::EPERM        then PermissionError.new(op, text, errno)
      when Errno::ENAMETOOLONG then InvalidError.new(op, text, errno)
      when Errno::EINVAL       then InvalidError.new(op, text, errno)
      else                          SystemError.new(op, text, errno)
      end
    end
  end

  # No such variable (get, unset), or the requested environment (loader,
  # static) was destroyed after boot, which is the default.
  class NotFoundError < Error; end

  # Not root (set, unset), or reading is restricted by
  # `security.bsd.unprivileged_kenv_read=0`.
  class PermissionError < Error; end

  # Name or value longer than 128 bytes, an empty value for `set`, or a
  # name that cannot be stored (empty, contains NUL).
  class InvalidError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/kenv` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize
      super("kenv", "FreeBSD::Kenv requires FreeBSD")
    end
  end
end
