class FreeBSD::Kqueue
  # Base class for all kqueue failures.
  class Error < Exception
    # The operation that failed (`"kqueue1"`, `"kevent"`, `"open"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      case errno
      when Errno::ESRCH, Errno::ENOENT then NotFoundError.new(op, text, errno)
      when Errno::EPERM, Errno::EACCES then PermissionError.new(op, text, errno)
      when Errno::EINVAL               then InvalidError.new(op, text, errno)
      when Errno::EBADF                then ClosedError.new(op, text, errno)
      else                                  SystemError.new(op, text, errno)
      end
    end
  end

  # The process, jail, file or registration does not exist (a process that
  # is gone, a jid nobody holds, deleting a watch that was never added).
  class NotFoundError < Error; end

  # The caller may not observe that process or file.
  class PermissionError < Error; end

  # An invalid argument, for example an unknown signal or timer interval.
  class InvalidError < Error; end

  # The kqueue (or a descriptor given to it) is closed.
  class ClosedError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/kqueue` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize
      super("kqueue", "FreeBSD::Kqueue requires FreeBSD")
    end
  end
end
