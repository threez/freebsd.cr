module FreeBSD::Jail
  # Base class for all jail failures. `message` carries the kernel's (or
  # libjail's) error text, e.g. `"jail_set: path: No such file or directory"`.
  class Error < Exception
    # The libjail / syscall operation that failed (`"jail_set"`, `"jail_remove"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end

    # Build the most specific error for a failed libjail call. `errno` must
    # be captured right after the failing call; the text comes from
    # libjail's global `jail_errmsg`.
    def self.from_libjail(op : String, errno : Errno) : Error
      text = Jail.last_errmsg || errno.message
      build(op, text.starts_with?("#{op}: ") ? text : "#{op}: #{text}", errno)
    end

    # Build the most specific error for a failed plain syscall (no errmsg).
    def self.from_errno(op : String, errno : Errno = Errno.value) : Error
      build(op, "#{op}: #{errno.message}", errno)
    end

    private def self.build(op, message, errno) : Error
      case errno
      when Errno::ENOENT then NotFoundError.new(op, message, errno)
      when Errno::EEXIST then ExistsError.new(op, message, errno)
      when Errno::EPERM  then PermissionError.new(op, message, errno)
      when Errno::EINVAL then InvalidParamError.new(op, message, errno)
      when Errno::EAGAIN then ResourceError.new(op, message, errno)
      else                    SystemError.new(op, message, errno)
      end
    end
  end

  # A parameter name the running kernel does not know (raised before any
  # jail is touched).
  class UnknownParamError < Error
    getter param : String

    def initialize(@param : String, message : String = "unknown parameter: #{param}")
      super("jailparam_init", message, Errno::ENOENT)
    end
  end

  # The jail does not exist (ENOENT).
  class NotFoundError < Error; end

  # A jail with that name/jid already exists (EEXIST).
  class ExistsError < Error; end

  # The caller lacks the privilege for the operation (EPERM), e.g. not root,
  # or already jailed with `children.max` exhausted.
  class PermissionError < Error; end

  # A parameter value is invalid or inconsistent (EINVAL).
  class InvalidParamError < Error; end

  # Out of jail IDs or `children.max` reached (EAGAIN).
  class ResourceError < Error; end

  # Any other errno.
  class SystemError < Error; end

  # The command given to `Handle#spawn` could not be executed inside the
  # jail (not found, not executable, …).
  class ExecError < Error; end

  # Raised when `freebsd/jail` is used on a platform without libjail.
  class UnsupportedPlatformError < Error
    def initialize
      super("libjail", "FreeBSD::Jail requires FreeBSD")
    end
  end
end
