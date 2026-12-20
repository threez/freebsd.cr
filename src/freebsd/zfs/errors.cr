module FreeBSD::ZFS
  # Base class for all ZFS failures. `message` reads like zfs(8)'s error
  # output, e.g. `"cannot create 'tank/a/b': parent does not exist"`.
  class Error < Exception
    # The libzfs operation that failed (`"zfs_create"`, `"zpool_import"`, …).
    getter op : String
    # libzfs error code (`EZFS_*`, see `zfs_error_t`), if libzfs reported one.
    getter code : Int32?

    def initialize(@op : String, message : String, @code : Int32? = nil)
      super(message)
    end

    # Builds the most specific error from the libzfs handle's last error.
    # Must be called right after the failing libzfs call.
    def self.from_libzfs(op : String, hdl, fallback : String? = nil) : Error
      {% if flag?(:freebsd) %}
        code = LibZFS.libzfs_errno(hdl)
        action = String.new(LibZFS.libzfs_error_action(hdl))
        description = String.new(LibZFS.libzfs_error_description(hdl))
        text = [action, description].reject(&.empty?).join(": ")
        text = fallback || "#{op} failed" if text.empty?
        build(op, text, code)
      {% else %}
        UnsupportedPlatformError.new
      {% end %}
    end

    # Builds an error from a plain errno (for calls that only set errno).
    def self.from_errno(op : String, errno : Errno = Errno.value, subject : String? = nil) : Error
      text = subject ? "#{op}: #{subject}: #{errno.message}" : "#{op}: #{errno.message}"
      case errno
      when Errno::ENOENT               then NotFoundError.new(op, text)
      when Errno::EEXIST               then ExistsError.new(op, text)
      when Errno::EPERM, Errno::EACCES then PermissionError.new(op, text)
      when Errno::EBUSY                then BusyError.new(op, text)
      when Errno::EINVAL               then InvalidError.new(op, text)
      else                                  SystemError.new(op, text)
      end
    end

    private def self.build(op : String, message : String, code : Int32?) : Error
      case code
      when 2009, 2022 # NOENT, POOLUNAVAIL
        NotFoundError.new(op, message, code)
      when 2008, 2060 # EXISTS, REFTAG_HOLD
        ExistsError.new(op, message, code)
      when 2031 # PERM
        PermissionError.new(op, message, code)
      when 2007, 2074 # BUSY, ACTIVE_POOL
        BusyError.new(op, message, code)
      when 2001, 2002, 2003, 2004, 2005, 2006, 2013, 2043, 2037 # BADPROP … INVALIDNAME, NAMETOOLONG, INVALCONFIG
        InvalidError.new(op, message, code)
      when 2032 # NOSPC
        NoSpaceError.new(op, message, code)
      else
        SystemError.new(op, message, code)
      end
    end
  end

  # No such dataset, snapshot or pool (`EZFS_NOENT`).
  class NotFoundError < Error; end

  # The dataset, pool or hold tag already exists (`EZFS_EXISTS`).
  class ExistsError < Error; end

  # Not allowed (`EZFS_PERM`): not root and no `zfs allow` delegation, or
  # inside a jail without a delegated dataset.
  class PermissionError < Error; end

  # The dataset or pool is busy (mounted, has dependents, is in use).
  class BusyError < Error; end

  # A bad name, property name, property value or vdev configuration
  # (rejected by libzfs before or by the kernel during the call).
  class InvalidError < Error; end

  # Out of space (`EZFS_NOSPC`).
  class NoSpaceError < Error; end

  # Something did not happen in time (e.g. `Volume#wait_device`).
  class TimeoutError < Error; end

  # Any other libzfs failure.
  class SystemError < Error; end

  # The dataset exists but is not of the type the operation needs
  # (e.g. `ZFS.snapshot("tank/fs")`).
  class TypeMismatchError < Error; end

  # Raised when `freebsd/zfs` is used on a platform without libzfs.
  class UnsupportedPlatformError < Error
    def initialize
      super("libzfs", "FreeBSD::ZFS requires FreeBSD")
    end
  end
end
