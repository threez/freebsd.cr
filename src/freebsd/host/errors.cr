module FreeBSD::Host
  # Base class for all host statistics failures.
  class Error < Exception
    # The operation that failed (`"memory"`, `"cpu"`, `"swap"`, …).
    getter op : String
    getter errno : Errno?

    def initialize(@op : String, message : String, @errno : Errno? = nil)
      super(message)
    end
  end

  # The kernel returned something unexpected: a short or misshapen value.
  class SystemError < Error; end

  # Raised when `freebsd/host` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize
      super("host", "FreeBSD::Host requires FreeBSD")
    end
  end
end
