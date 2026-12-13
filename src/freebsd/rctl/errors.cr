module FreeBSD::Rctl
  # Base class for all rctl failures.
  class Error < Exception
    # The system call that failed (`"rctl_add_rule"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # Builds the most specific error for a failed rctl call on `input` (the
    # rule or filter that was sent).
    def self.from_errno(op : String, input : String, errno : Errno = Errno.value) : Error
      message = "#{op}: #{input}: #{errno.message}"
      case errno
      when Errno::ENOSYS
        NotEnabledError.new(op, "#{op}: #{errno.message} (RACCT/RCTL is off: set kern.racct.enable=1 in /boot/loader.conf and reboot)", errno)
      when Errno::EPERM        then PermissionError.new(op, message, errno)
      when Errno::EINVAL       then InvalidRuleError.new(op, message, errno)
      when Errno::ESRCH        then NotFoundError.new(op, message, errno)
      when Errno::EOPNOTSUPP   then UnsupportedRuleError.new(op, message, errno)
      when Errno::ERANGE       then InvalidRuleError.new(op, "#{op}: #{input}: amount out of range", errno)
      when Errno::ENAMETOOLONG then InvalidRuleError.new(op, message, errno)
      else                          SystemError.new(op, message, errno)
      end
    end
  end

  # Resource accounting is not available: the kernel lacks RACCT/RCTL or
  # `kern.racct.enable` is 0 (a boot-time tunable) (ENOSYS).
  class NotEnabledError < Error; end

  # Not root, or inside a jail (EPERM). Every rctl call, reads included,
  # needs privilege.
  class PermissionError < Error; end

  # The kernel rejected the rule or filter (EINVAL, ERANGE, ENAMETOOLONG).
  class InvalidRuleError < Error; end

  # The rule is well-formed but not supported, e.g. `deny` on `cputime` or
  # `throttle` on `memoryuse` (EOPNOTSUPP).
  class UnsupportedRuleError < Error; end

  # No process matches the filter (ESRCH).
  class NotFoundError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # A rule, usage line or amount that could not be parsed.
  class ParseError < Error
    def initialize(message : String)
      super("parse", message)
    end
  end

  # Raised when `freebsd/rctl` is used on a platform without rctl(2).
  class UnsupportedPlatformError < Error
    def initialize
      super("rctl", "FreeBSD::Rctl requires FreeBSD")
    end
  end
end
