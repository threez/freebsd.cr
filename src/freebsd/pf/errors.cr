module FreeBSD::PF
  # Base class for all pf failures.
  class Error < Exception
    # The kernel operation that failed (`"PFNL_CMD_ADDRULE"`, `"open /dev/pf"`,
    # …), or `"rule"` for rules the DSL refuses before talking to the kernel.
    getter op : String
    # The errno the kernel returned, if any.
    getter errno : Errno?
    # Set when a transaction failed and rolling it back failed too (the
    # inactive rule set stays allocated until the next `DIOCXBEGIN`).
    property rollback_errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # Builds the most specific error for a failed ioctl or syscall.
    def self.from_errno(op : String, errno : Errno = Errno.value, subject : String? = nil) : Error
      text = subject ? "#{op}: #{subject}: #{errno.message}" : "#{op}: #{errno.message}"
      case errno
      when Errno::ENOENT, Errno::ESRCH then NotFoundError.new(op, text, errno)
      when Errno::EEXIST               then ExistsError.new(op, text, errno)
      when Errno::EPERM, Errno::EACCES then PermissionError.new(op, text, errno)
      when Errno::EBUSY                then BusyError.new(op, text, errno)
      when Errno::EINVAL, Errno::ERANGE,
           Errno::E2BIG, Errno::EAFNOSUPPORT,
           Errno::EBADMSG then InvalidError.new(op, text, errno)
      else SystemError.new(op, text, errno)
      end
    end
  end

  # No such anchor, table, state or address (`ENOENT`/`ESRCH`). Also raised
  # by `PF.disable` when pf is not running.
  class NotFoundError < Error; end

  # It already exists (`EEXIST`), e.g. `PF.enable` when pf is running.
  class ExistsError < Error; end

  # Not allowed: `/dev/pf` is only open to root.
  class PermissionError < Error; end

  # The kernel is busy, or a transaction ticket went stale because someone
  # else changed the same rule set at the same time (`EBUSY`).
  class BusyError < Error; end

  # The kernel refused a value (`EINVAL`, `ERANGE`, …).
  class InvalidError < Error; end

  # A rule the DSL refuses before anything is sent to the kernel. The
  # message lists every problem found, one per line.
  class RuleError < InvalidError
    # Each problem found, e.g. `"pass: a port needs proto tcp or udp"`.
    getter problems : Array(String)

    def initialize(@problems : Array(String))
      super("rule", @problems.join("\n"))
    end
  end

  # Anything else, including `/dev/pf` missing (pf.ko not loaded).
  class SystemError < Error; end

  # Raised on platforms without pf (anything but FreeBSD).
  class UnsupportedPlatformError < Error
    def initialize
      super("platform", "FreeBSD::PF requires FreeBSD")
    end
  end
end
