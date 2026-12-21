module FreeBSD::Devd
  # Base class for all devd failures.
  class Error < Exception
    getter errno : Errno?

    def initialize(message : String, @errno : Errno? = nil)
      super(message)
    end
  end

  # devd is not running: its socket is missing or refuses connections.
  class NotRunningError < Error; end

  # A line that is not a devd event.
  class ParseError < Error; end

  # The peer sent a line longer than `Connection::MAX_LINE` without a newline.
  class LineTooLongError < Error; end

  class UnsupportedPlatformError < Error
    def initialize
      super("FreeBSD::Devd requires FreeBSD")
    end
  end
end
