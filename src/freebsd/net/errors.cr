module FreeBSD::Net
  # Base class for all failures. `message` carries the kernel's explanation
  # when netlink gave one ("unable to find interface foo0").
  class Error < Exception
    # The operation that failed (`"RTM_NEWLINK"`, `"SIOCSIFNAME"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    def self.from_errno(op : String, errno : Errno = Errno.value, subject : String? = nil) : Error
      text = subject ? "#{op}: #{subject}: #{errno.message}" : "#{op}: #{errno.message}"
      build(op, text, errno)
    end

    # :nodoc:
    def self.from_netlink(op : String, error : FreeBSD::Netlink::Error, subject : String? = nil) : Error
      text = error.kernel_message ? "#{error.errno.message} (#{error.kernel_message})" : error.errno.message
      build(op, subject ? "#{op}: #{subject}: #{text}" : "#{op}: #{text}", error.errno)
    end

    private def self.build(op : String, text : String, errno : Errno) : Error
      case errno
      when Errno::ENOENT, Errno::ENXIO, Errno::ESRCH then NotFoundError.new(op, text, errno)
      when Errno::EEXIST                             then ExistsError.new(op, text, errno)
      when Errno::EPERM, Errno::EACCES               then PermissionError.new(op, text, errno)
      when Errno::EBUSY                              then BusyError.new(op, text, errno)
      when Errno::EINVAL, Errno::EAFNOSUPPORT        then InvalidError.new(op, text, errno)
      else                                                SystemError.new(op, text, errno)
      end
    end
  end

  # No such interface, address or jail.
  class NotFoundError < Error; end

  # It exists already (an interface name, an address).
  class ExistsError < Error; end

  # Not root.
  class PermissionError < Error; end

  class BusyError < Error; end

  # A bad name or value (also raised by the DSL before anything changes).
  class InvalidError < Error; end

  class SystemError < Error; end

  class UnsupportedPlatformError < Error
    def initialize
      super("platform", "FreeBSD::Net requires FreeBSD")
    end
  end
end
