module FreeBSD::Netgraph
  # Base class for all netgraph failures.
  class Error < Exception
    # The operation that failed (`"mkpeer"`, `"msg bridge0: getstats"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    def self.from_errno(op : String, errno : Errno = Errno.value, subject : String? = nil) : Error
      text = subject ? "#{op}: #{subject}: #{errno.message}" : "#{op}: #{errno.message}"
      case errno
      when Errno::ENOENT, Errno::ESRCH   then NotFoundError.new(op, text, errno)
      when Errno::EEXIST, Errno::EISCONN then ExistsError.new(op, text, errno)
      when Errno::EPERM, Errno::EACCES   then PermissionError.new(op, text, errno)
      when Errno::EINVAL                 then InvalidError.new(op, text, errno)
      else                                    SystemError.new(op, text, errno)
      end
    end
  end

  # No such node, hook or path.
  class NotFoundError < Error; end

  # The name or hook is taken.
  class ExistsError < Error; end

  # Not root.
  class PermissionError < Error; end

  # A bad name, type, hook or message.
  class InvalidError < Error; end

  class SystemError < Error; end

  class UnsupportedPlatformError < Error
    def initialize
      super("platform", "FreeBSD::Netgraph requires FreeBSD")
    end
  end
end
