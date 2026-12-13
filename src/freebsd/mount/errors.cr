module FreeBSD::Mount
  # Base class for all mount failures. `message` carries the kernel's own
  # explanation when nmount(2) gave one (`"Invalid fstype"`).
  class Error < Exception
    # The system call that failed (`"nmount"`, `"unmount"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # Builds the most specific error for a failed call on `subject` (a
    # path), with the kernel's error text when there is one.
    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value, kernel_message : String? = nil) : Error
      text = "#{op} #{subject}: #{errno.message}"
      text += " (#{kernel_message})" if kernel_message && !kernel_message.empty?
      case errno
      when Errno::EPERM   then PermissionError.new(op, text, errno)
      when Errno::ENOENT  then NotFoundError.new(op, text, errno)
      when Errno::ENOTDIR then NotFoundError.new(op, text, errno)
      when Errno::EBUSY   then BusyError.new(op, text, errno)
      when Errno::EINVAL
        # EINVAL "Invalid fstype": no filesystem or module of that name
        kernel_message == "Invalid fstype" ? UnknownTypeError.new(op, text, errno) : InvalidError.new(op, text, errno)
      when Errno::ENODEV       then UnknownTypeError.new(op, text, errno)
      when Errno::EOPNOTSUPP   then NotSupportedError.new(op, text, errno)
      when Errno::ENAMETOOLONG then InvalidError.new(op, text, errno)
      else                          SystemError.new(op, text, errno)
      end
    end
  end

  # Not root, or not allowed in this jail (EPERM).
  class PermissionError < Error; end

  # The mount point or source does not exist, or is not a directory
  # (ENOENT, ENOTDIR); also an unmount of something that is not mounted.
  class NotFoundError < Error; end

  # The filesystem is in use (EBUSY), or the mount point is covered or not
  # empty with `nocover` / `emptydir`.
  class BusyError < Error; end

  # The kernel rejected an option or value (EINVAL); the message says which.
  class InvalidError < Error; end

  # No such filesystem type, and no kernel module for it (EINVAL "Invalid
  # fstype", ENODEV).
  class UnknownTypeError < Error; end

  # The filesystem does not support the operation, e.g. remounting a nullfs
  # (EOPNOTSUPP).
  class NotSupportedError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/mount` is used on a platform without nmount(2).
  class UnsupportedPlatformError < Error
    def initialize
      super("nmount", "FreeBSD::Mount requires FreeBSD")
    end
  end
end
