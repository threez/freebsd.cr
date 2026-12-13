module FreeBSD::Bhyve
  # Base class for all bhyve failures.
  class Error < Exception
    # The operation that failed (`"vm_create"`, `"bhyve"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # Builds the most specific error for a failed libvmmapi call or syscall.
    def self.from_errno(op : String, errno : Errno = Errno.value, subject : String? = nil) : Error
      text = subject ? "#{op}: #{subject}: #{errno.message}" : "#{op}: #{errno.message}"
      case errno
      when Errno::ENOENT               then NotFoundError.new(op, text, errno)
      when Errno::EEXIST               then ExistsError.new(op, text, errno)
      when Errno::EPERM, Errno::EACCES then PermissionError.new(op, text, errno)
      when Errno::EBUSY                then BusyError.new(op, text, errno)
      when Errno::EINVAL               then InvalidError.new(op, text, errno)
      else                                  SystemError.new(op, text, errno)
      end
    end
  end

  # No such VM (or vmm.ko is not loaded).
  class NotFoundError < Error; end

  # A VM with that name exists.
  class ExistsError < Error; end

  # Not root.
  class PermissionError < Error; end

  # The VM is busy.
  class BusyError < Error; end

  # A bad name or value (also raised by the DSL before anything starts).
  class InvalidError < Error; end

  # bhyve(8) or bhyveload(8) failed to start the guest; the message has
  # their error output.
  class GuestError < Error
    # The program's exit status.
    getter status : Process::Status?

    def initialize(op : String, message : String, @status : Process::Status? = nil)
      super(op, message)
    end
  end

  # Anything else.
  class SystemError < Error; end

  # Raised on platforms without bhyve (anything but FreeBSD/amd64).
  class UnsupportedPlatformError < Error
    def initialize
      super("platform", "FreeBSD::Bhyve requires FreeBSD")
    end
  end
end
