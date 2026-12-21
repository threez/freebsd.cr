module FreeBSD::Procctl
  # Base class for all procctl failures.
  class Error < Exception
    # The operation that failed (`"PROC_REAP_ACQUIRE"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.from_errno(op : String, errno : Errno = Errno.value) : Error
      text = "procctl #{op}: #{errno.message}"
      # ECAPMODE (94) is not named by Crystal's Errno.
      if {{ flag?(:freebsd) }} && errno.value == 94
        return CapabilityModeError.new(op, "#{text} (procctl(2) is not allowed in capability mode)", errno)
      end
      case errno
      when Errno::EPERM  then PermissionError.new(op, text, errno)
      when Errno::ESRCH  then NotFoundError.new(op, text, errno)
      when Errno::EBUSY  then BusyError.new(op, text, errno)
      when Errno::EINVAL then InvalidError.new(op, text, errno)
      else                    SystemError.new(op, text, errno)
      end
    end
  end

  # ESRCH: no such process, or (reaper kill) no descendants to signal.
  class NotFoundError < Error; end

  # EPERM: no right to debug (for `*_CTL`) or observe (for status) the
  # target, or a forbidden transition (re-enabling tracing of another
  # process, `Reaper.acquire` for a pid other than the caller's).
  class PermissionError < Error; end

  # EBUSY: the process is already a reaper, or is being traced
  # (`PROC_TRACE_CTL`).
  class BusyError < Error; end

  # EINVAL: unsupported value (e.g. re-enabling stack gaps that were
  # disabled, `Reaper.release` by init, an unknown signal).
  class InvalidError < Error; end

  # The process is not a reaper (`Reaper.pids`/`kill`/`terminate_all`/`reap`
  # refuse to act on the reaper above it, normally init(8)).
  class NotReaperError < InvalidError; end

  # ECAPMODE: procctl(2) is not available after `cap_enter(2)`.
  class CapabilityModeError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/procctl` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize
      super("procctl", "FreeBSD::Procctl requires FreeBSD")
    end
  end
end
