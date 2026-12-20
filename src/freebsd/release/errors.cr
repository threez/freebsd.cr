module FreeBSD::Release
  # Base class for all release image failures.
  class Error < Exception
  end

  # The HTTP request failed: connection, TLS, timeout, too many redirects
  # or an unexpected status.
  class DownloadError < Error
    # The HTTP status, nil when no response arrived.
    getter status : Int32?
    getter url : String

    def initialize(message : String, @url : String, @status : Int32? = nil, cause : Exception? = nil)
      super(message, cause)
    end
  end

  # The download does not match its checksum (corrupt or truncated).
  class ChecksumMismatchError < Error
    getter file_name : String
    getter expected : String
    getter actual : String

    def initialize(@file_name : String, @expected : String, @actual : String)
      super("checksum mismatch for #{@file_name}: expected #{@expected}, got #{@actual}")
    end
  end

  # The CHECKSUM file has no line for the file.
  class ChecksumNotFoundError < Error
  end

  # A CHECKSUM file or image file name that cannot be parsed.
  class ParseError < Error
  end
end
