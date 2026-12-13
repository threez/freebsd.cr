module FreeBSD::Cpuset
  # Base class for all cpuset failures.
  class Error < Exception
    # The system call that failed (`"cpuset_setaffinity"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      case errno
      when Errno::EPERM   then PermissionError.new(op, text, errno)
      when Errno::ESRCH   then NotFoundError.new(op, text, errno)
      when Errno::EINVAL  then InvalidError.new(op, text, errno)
      when Errno::EDEADLK then InvalidError.new(op, "#{text} (no allowed CPU would be left)", errno)
      when Errno::ERANGE  then InvalidError.new(op, text, errno)
      else                     SystemError.new(op, text, errno)
      end
    end
  end

  # Not allowed to change that process, jail or set (EPERM).
  class PermissionError < Error; end

  # No such process, thread, jail, set, IRQ or domain (ESRCH).
  class NotFoundError < Error; end

  # The mask or policy is not allowed (EINVAL), e.g. CPUs outside the set,
  # or a change that would leave a thread with no CPU (EDEADLK).
  class InvalidError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/cpuset` is used on a platform without cpuset(2).
  class UnsupportedPlatformError < Error
    def initialize
      super("cpuset", "FreeBSD::Cpuset requires FreeBSD")
    end
  end
end
