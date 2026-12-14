module FreeBSD::MAC
  # Base class for all MAC failures.
  class Error < Exception
    # The operation that failed (`"bsde_add_rule"`, `"sysctl"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.build(op : String, text : String, errno : Errno?) : Error
      case errno
      when Errno::EPERM, Errno::EACCES then PermissionError.new(op, text, errno)
      when Errno::ENOENT               then NotFoundError.new(op, text, errno)
      when Errno::EINVAL               then InvalidError.new(op, text, errno)
      else                                  SystemError.new(op, text, errno)
      end
    end
  end

  # Not root (or a jail without the right to change it).
  class PermissionError < Error; end

  # No such rule, or the policy module is not loaded.
  class NotFoundError < Error; end

  # A rule or value the parser or the kernel refuses.
  class InvalidError < Error; end

  class SystemError < Error; end

  # Raised when `freebsd/mac` is used on a platform without MAC policies.
  class UnsupportedPlatformError < Error
    def initialize
      super("mac", "FreeBSD::MAC requires FreeBSD")
    end
  end
end
