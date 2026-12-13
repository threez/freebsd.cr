module FreeBSD::Procstat
  # Base class for all procstat failures.
  class Error < Exception
    # The call that failed (`"sysctl(kern.proc)"`, `"procstat_getfiles"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      case errno
      when Errno::ESRCH, Errno::ENOENT then NotFoundError.new(op, text, errno)
      when Errno::EPERM, Errno::EACCES then PermissionError.new(op, text, errno)
      else                                  SystemError.new(op, text, errno)
      end
    end
  end

  # No such process (it may have exited).
  class NotFoundError < Error; end

  # Not allowed to look at that process (another user's, without root).
  class PermissionError < Error; end

  # Any other failure.
  class SystemError < Error; end

  # Raised when `freebsd/procstat` is used on a platform without libprocstat.
  class UnsupportedPlatformError < Error
    def initialize
      super("procstat", "FreeBSD::Procstat requires FreeBSD")
    end
  end
end
