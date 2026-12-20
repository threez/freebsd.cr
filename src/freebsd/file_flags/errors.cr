module FreeBSD::FileFlags
  # Base class for all file flag failures.
  class Error < Exception
    # The call that failed (`"chflags"`, `"lchflags"`, `"fchflags"`, `"stat"`).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      case errno
      when Errno::ENOENT, Errno::ENOTDIR then NotFoundError.new(op, text, errno)
      when Errno::EPERM, Errno::EACCES   then PermissionError.new(op, "#{text} (not the owner, or the flag needs root)", errno)
      when Errno::EROFS                  then ReadOnlyError.new(op, text, errno)
      when Errno::EOPNOTSUPP             then NotSupportedError.new(op, "#{text} (the file system keeps no such flags)", errno)
      when Errno::EINVAL                 then InvalidError.new(op, text, errno)
      else                                    SystemError.new(op, text, errno)
      end
    end
  end

  # The file does not exist.
  class NotFoundError < Error; end

  # Not the owner, not root for a system flag, or the file is immutable.
  class PermissionError < Error; end

  # A system flag (`schg`, `sappnd`, `sunlnk`, `arch`) cannot be changed
  # because the kernel runs at a raised securelevel (security(7)): at
  # securelevel 1 and above the system flags can no longer be set or
  # cleared, and a file that has them can no longer have any flag
  # changed. Only a reboot to single-user mode lowers it.
  class SecurelevelError < PermissionError
    getter securelevel : Int32

    def initialize(op : String, message : String, @securelevel : Int32, errno : Errno? = nil)
      super(op, message, errno)
    end
  end

  # The file system is mounted read-only.
  class ReadOnlyError < Error; end

  # The file system does not support file flags (or this one).
  class NotSupportedError < Error; end

  # An unknown flag name or an invalid argument.
  class InvalidError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/file_flags` is used on a platform it does not
  # support.
  class UnsupportedPlatformError < Error
    def initialize
      super("file_flags", "FreeBSD::FileFlags requires FreeBSD")
    end
  end
end
