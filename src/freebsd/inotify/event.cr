class FreeBSD::Inotify
  # The events of <sys/inotify.h> (`IN_*`), the flags that change how a
  # watch behaves, and the flags the kernel adds to a report. The same
  # type is used to ask for events and to read them back: an event's
  # `mask` has the one (or more) event bit set, plus `IsDir`, `Ignored`,
  # `Unmount` or `QOverflow` where they apply.
  @[Flags]
  enum Mask : UInt32
    # A file was read (read, copy_file_range, sendfile, getdirentries).
    Access = 0x00000001
    # A file's contents were written.
    Modify = 0x00000002
    # Metadata changed (chmod, chown, utimes, link count).
    Attrib = 0x00000004
    # A file opened for writing was closed.
    CloseWrite = 0x00000008
    # A file opened read-only was closed.
    CloseNowrite = 0x00000010
    # A file was opened.
    Open = 0x00000020
    # An entry was renamed away from a watched directory.
    MovedFrom = 0x00000040
    # An entry was renamed into a watched directory.
    MovedTo = 0x00000080
    # An entry was created in a watched directory.
    Create = 0x00000100
    # An entry was removed from a watched directory.
    Delete = 0x00000200
    # The watched object was deleted (its last link went away).
    DeleteSelf = 0x00000400
    # The watched object was renamed.
    MoveSelf = 0x00000800

    # `CloseWrite | CloseNowrite`
    Close = 0x00000018
    # `MovedFrom | MovedTo`
    Move = 0x000000c0
    # Every event above (`IN_ALL_EVENTS`).
    AllEvents = 0x00000fff

    # Watch flags, only given to `Inotify#watch`:
    # Fail with `NotDirectoryError` unless the path is a directory.
    OnlyDir = 0x01000000
    # Watch a symbolic link itself instead of what it points to.
    DontFollow = 0x02000000
    # Currently without effect (see inotify(2) BUGS).
    ExclUnlink = 0x04000000
    # Fail with `AlreadyWatchedError` if the object is watched already,
    # instead of replacing the mask.
    MaskCreate = 0x10000000
    # Add to the mask of an existing watch instead of replacing it.
    MaskAdd = 0x20000000
    # Remove the watch after its first event (an `Ignored` follows).
    OneShot = 0x80000000_u32

    # Reported by the kernel:
    # The file system holding the watched object was unmounted.
    Unmount = 0x00002000
    # Events were dropped: the queue passed `vfs.inotify.max_events`.
    # `Event#wd` is -1.
    QOverflow = 0x00004000
    # The watch is gone (the object was deleted, `OneShot`, `unwatch`,
    # or an unmount); it will not report again.
    Ignored = 0x00008000
    # The subject of the event is a directory.
    IsDir = 0x40000000

    # The events asked for, without watch flags and report flags.
    def events : Mask
      self & AllEvents
    end
  end

  # One record read from an inotify descriptor.
  struct Event
    # The watch descriptor returned by `Inotify#watch` (-1 for an
    # overflow).
    getter wd : Int32
    getter mask : Mask
    # Links the `MovedFrom` and `MovedTo` events of one rename.
    getter cookie : UInt32
    # The directory entry the event is about, nil when it is the watched
    # object itself.
    getter name : String?
    # The path given to `Inotify#watch` for this watch (relative to its
    # directory descriptor for `watch(dir, path)`), nil when the watch
    # is not known (an overflow, or one removed already).
    getter watch_path : String?

    def initialize(@wd : Int32, @mask : Mask, @cookie : UInt32, @name : String?, @watch_path : String? = nil)
    end

    # The event concerns a directory.
    def dir? : Bool
      @mask.is_dir?
    end

    # The watch is gone: no more events for `#wd`.
    def ignored? : Bool
      @mask.ignored?
    end

    # The kernel dropped events (the reader was too slow); rescan what
    # you watch.
    def overflow? : Bool
      @mask.q_overflow?
    end

    # The path of the entry: `watch_path/name`, or `watch_path` for the
    # watched object itself. Nil when the watch is not known.
    def path : String?
      base = @watch_path || return
      name = @name || return base
      File.join(base, name)
    end

    # Events as decoded from a read buffer: `wd`, `mask`, `cookie`, `len`
    # (native endian) then `len` bytes of name, nul padded. Raises
    # `ArgumentError` on a truncated record.
    def self.parse(bytes : Bytes, watches : Hash(Int32, String)? = nil) : Array(Event)
      events = [] of Event
      pos = 0
      while pos < bytes.size
        raise ArgumentError.new("truncated inotify record at #{pos}") if bytes.size - pos < HEADER_SIZE
        wd = IO::ByteFormat::SystemEndian.decode(Int32, bytes[pos, 4])
        mask = IO::ByteFormat::SystemEndian.decode(UInt32, bytes[pos + 4, 4])
        cookie = IO::ByteFormat::SystemEndian.decode(UInt32, bytes[pos + 8, 4])
        len = IO::ByteFormat::SystemEndian.decode(UInt32, bytes[pos + 12, 4]).to_i
        pos += HEADER_SIZE
        raise ArgumentError.new("truncated inotify name at #{pos}") if bytes.size - pos < len
        name = nil
        if len > 0
          raw = bytes[pos, len]
          nul = raw.index(0_u8) || raw.size
          name = String.new(raw[0, nul])
        end
        pos += len
        events << new(wd, Mask.new(mask), cookie, name, watches.try(&.[wd]?))
      end
      events
    end

    HEADER_SIZE = 16
  end
end
