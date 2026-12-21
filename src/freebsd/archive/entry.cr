module FreeBSD::Archive
  # What an entry is (the file-type bits of its mode).
  enum EntryType
    File
    Directory
    Symlink
    CharDevice
    BlockDevice
    Fifo
    Socket
    Unknown
  end

  # An archive member's header. A copy: it stays valid after the reader
  # moved on. The data is read from the `Reader` while it is positioned
  # on this entry.
  #
  # **The fields are as the archive says, not checked.** `path` may be
  # absolute or contain `..`, `symlink_target` can point anywhere, and
  # `mode` keeps the setuid, setgid and sticky bits. Nothing in this
  # library extracts entries; a consumer that does must sanitise them (no
  # absolute path, no `..`, do not write through symlinks, mask the mode).
  # A `mtime` outside the years 1 to 9999 is clamped to that range.
  struct Entry
    # Unix seconds of 0001-01-01 and 9999-12-31 23:59:59 (`Time.unix` limits).
    MIN_UNIX = -62135596800_i64
    MAX_UNIX = 253402300799_i64

    getter path : String
    getter type : EntryType
    # Size in bytes; nil when the format does not store it up front
    # (e.g. a raw compressed stream).
    getter size : Int64?
    # Mode bits (`0o755`) without the file-type bits, including setuid,
    # setgid and sticky (`0o7777` mask).
    getter mode : UInt32
    getter mtime : Time
    getter uid : Int64
    getter gid : Int64
    getter uname : String?
    getter gname : String?
    # The target when this is a symlink.
    getter symlink_target : String?

    def initialize(@path : String, @type : EntryType, @size : Int64?, @mode : UInt32, @mtime : Time,
                   @uid : Int64 = 0_i64, @gid : Int64 = 0_i64, @uname : String? = nil,
                   @gname : String? = nil, @symlink_target : String? = nil)
    end

    def file? : Bool
      type.file?
    end

    def directory? : Bool
      type.directory?
    end

    def symlink? : Bool
      type.symlink?
    end

    {% if flag?(:freebsd) %}
      # :nodoc:
      def self.from_handle(handle : LibArchive::EntryHandle) : Entry
        type = case LibArchive.archive_entry_filetype(handle) & LibArchive::AE_IFMT
               when LibArchive::AE_IFREG  then EntryType::File
               when LibArchive::AE_IFDIR  then EntryType::Directory
               when LibArchive::AE_IFLNK  then EntryType::Symlink
               when LibArchive::AE_IFCHR  then EntryType::CharDevice
               when LibArchive::AE_IFBLK  then EntryType::BlockDevice
               when LibArchive::AE_IFIFO  then EntryType::Fifo
               when LibArchive::AE_IFSOCK then EntryType::Socket
               else                            EntryType::Unknown
               end
        size = LibArchive.archive_entry_size_is_set(handle) != 0 ? LibArchive.archive_entry_size(handle) : nil
        mtime = Time.unix(LibArchive.archive_entry_mtime(handle).to_i64.clamp(MIN_UNIX, MAX_UNIX))
        new(Archive.str(LibArchive.archive_entry_pathname(handle)) || "", type, size,
          LibArchive.archive_entry_mode(handle) & 0o7777_u32, mtime,
          LibArchive.archive_entry_uid(handle), LibArchive.archive_entry_gid(handle),
          Archive.str(LibArchive.archive_entry_uname(handle)),
          Archive.str(LibArchive.archive_entry_gname(handle)),
          Archive.str(LibArchive.archive_entry_symlink(handle)))
      end
    {% end %}
  end

  # :nodoc:
  def self.str(pointer : Pointer(UInt8)) : String?
    pointer.null? ? nil : String.new(pointer)
  end

  # :nodoc:
  def self.ensure_supported! : Nil
    {% unless flag?(:freebsd) %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
