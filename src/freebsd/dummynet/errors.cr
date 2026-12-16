module FreeBSD::Dummynet
  # Base class for all dummynet failures.
  class Error < Exception
    # The operation that failed (`"configure pipe 1"`, `"list"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.from_errno(op : String, errno : Errno = Errno.value) : Error
      text = "#{op}: #{errno.message}"
      case errno
      when Errno::ENOPROTOOPT
        NotLoadedError.new(op, "#{op}: dummynet is not loaded (kldload dummynet)", errno)
      when Errno::EPERM, Errno::EACCES
        PermissionError.new(op, "#{text} (needs root, securelevel < 3 to change)", errno)
      when Errno::EINVAL then InvalidError.new(op, text, errno)
      when Errno::ENOENT then NotFoundError.new(op, text, errno)
      else                    SystemError.new(op, text, errno)
      end
    end
  end

  # The dummynet kernel module is not loaded (`kldload dummynet`).
  class NotLoadedError < Error; end

  # Not root (or in a jail without its own network stack), or the
  # securelevel forbids changes.
  class PermissionError < Error; end

  # The kernel rejected the configuration, or an argument is out of range.
  class InvalidError < Error; end

  # No such pipe, queue or scheduler.
  class NotFoundError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/dummynet` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize
      super("dummynet", "FreeBSD::Dummynet requires FreeBSD")
    end
  end
end
