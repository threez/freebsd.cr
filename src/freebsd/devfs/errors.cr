module FreeBSD::Devfs
  # Base class for all devfs failures.
  class Error < Exception
    # The operation that failed (`"DEVFSIO_RADD"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    def self.from_errno(op : String, subject : String, errno : Errno = Errno.value) : Error
      text = "#{op} #{subject}: #{errno.message}"
      case errno
      when Errno::EPERM  then PermissionError.new(op, text, errno)
      when Errno::ENOENT then NotFoundError.new(op, text, errno)
      when Errno::ESRCH  then NotFoundError.new(op, text, errno)
      when Errno::EEXIST then ExistsError.new(op, text, errno)
      when Errno::EINVAL then InvalidError.new(op, text, errno)
      else                    SystemError.new(op, text, errno)
      end
    end
  end

  # `Ruleset#replace` failed to add the new rules and then failed to put the
  # old ones back: the ruleset is incomplete. `cause` is the first failure,
  # `restore_error` the second.
  class RestoreError < Error
    getter restore_error : Exception

    def initialize(message : String, cause : Exception, @restore_error : Exception)
      super("DEVFSIO_RADD", message)
      @cause = cause
    end
  end

  # Not root, or inside a jail (EPERM).
  class PermissionError < Error; end

  # No such ruleset or rule, or an `include` of a ruleset that does not
  # exist (ENOENT, ESRCH).
  class NotFoundError < Error; end

  # A rule with that number exists already (EEXIST).
  class ExistsError < Error; end

  # The kernel rejected the rule (EINVAL), e.g. ruleset 0 or a ruleset that
  # includes itself.
  class InvalidError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # A devfs.rules(5) file or rule that could not be parsed.
  class ParseError < Error
    def initialize(message : String)
      super("parse", message)
    end
  end

  # Raised when `freebsd/devfs` is used on a platform without devfs.
  class UnsupportedPlatformError < Error
    def initialize
      super("devfs", "FreeBSD::Devfs requires FreeBSD")
    end
  end
end
