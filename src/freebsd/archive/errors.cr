module FreeBSD::Archive
  # Base class for all libarchive failures.
  class Error < Exception
    # The libarchive errno (`archive_errno`), 0 when it has none.
    getter errno : Int32

    def initialize(message : String, @errno : Int32 = 0, cause : Exception? = nil)
      super(message, cause)
    end
  end

  # Reading failed: truncated or corrupt archive, unknown format or
  # compression, or the source `IO` raised (see `#cause`).
  class ReadError < Error; end

  # Writing failed: unusable options or entries, or the sink `IO` raised
  # (see `#cause`).
  class WriteError < Error; end

  # A writer option string libarchive does not know.
  class OptionError < WriteError; end

  # Raised when `freebsd/archive` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize
      super("FreeBSD::Archive requires FreeBSD (libarchive)")
    end
  end
end
