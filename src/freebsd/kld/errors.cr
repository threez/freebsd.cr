module FreeBSD::Kld
  # Base class for all kld failures.
  class Error < Exception
    # The operation that failed (`"kldload"`, `"kldunload"`, `"kldstat"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # :nodoc:
    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      # EFTYPE (79), which Crystal's Errno does not name: the file is not
      # in a format any kernel linker class reads.
      if {{ flag?(:freebsd) }} && errno.value == 79
        return InvalidError.new(op, "#{text} (not a loadable kernel module)", errno)
      end
      case errno
      when Errno::ENOENT  then NotFoundError.new(op, text, errno)
      when Errno::EEXIST  then AlreadyLoadedError.new(op, text, errno)
      when Errno::EPERM   then PermissionError.new(op, "#{text} (needs root on the host, securelevel <= 0)", errno)
      when Errno::EBUSY   then BusyError.new(op, text, errno)
      when Errno::ENOEXEC then InvalidError.new(op, "#{text} (not a loadable kernel module)", errno)
      when Errno::EINVAL  then InvalidError.new(op, text, errno)
      else                     SystemError.new(op, text, errno)
      end
    end
  end

  # No such file or module: not loaded, or not found in `kern.module_path`.
  class NotFoundError < Error; end

  # The file (or a module it contains) is loaded already, possibly built
  # into the kernel.
  class AlreadyLoadedError < Error; end

  # Not root, inside a jail, or the securelevel forbids loading and
  # unloading.
  class PermissionError < Error; end

  # The file is in use: other files depend on it, it was loaded by the
  # kernel (as a dependency or at boot by the loader without a user
  # reference), or one of its modules refused to unload.
  class BusyError < Error; end

  # Not a kernel module, or an invalid argument.
  class InvalidError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # Raised when `freebsd/kld` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize
      super("kld", "FreeBSD::Kld requires FreeBSD")
    end
  end
end
