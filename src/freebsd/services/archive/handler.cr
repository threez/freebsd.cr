module FreeBSD::Services::Archive
  # The archive service. Wraps `::FreeBSD::Archive::Reader`; nothing here
  # parses a format itself.
  #
  # **An empty configuration allows nothing**: no compression, and every
  # numeric limit is 0, which refuses the command that it limits. Pass the
  # limits you want:
  #
  # ```
  # class MyArchive < FreeBSD::Services::Archive::Server
  #   def initialize
  #     super(filters: ["xz", "zstd", "gzip", "bzip2"], max_entries: 100_000,
  #       max_entry_bytes: 1_u64 << 30, max_total_bytes: 4_u64 << 30)
  #   end
  # end
  # ```
  #
  # A client may ask for less than a limit (`max_bytes`, `max_entries`),
  # never for more.
  class Server < Api::Handler
    # The compressions the handler knows (`::FreeBSD::Archive::Reader::FILTER_NAMES`)
    # and `"none"` (a stream that is not compressed, for `decompress`).
    ALLOWED_NAMES = ::FreeBSD::Archive::Reader::FILTER_NAMES + ["none"]

    # What a `list` page may hold (one frame is at most 1 MiB with the
    # default edge limits): an estimate of the encoded size of the entries.
    PAGE_BYTES = 640 * 1024
    # Estimated wire size of an entry besides its strings.
    ENTRY_OVERHEAD = 700

    getter filters : Array(String)
    getter max_entries : Int32
    getter max_entry_bytes : UInt64
    getter max_total_bytes : UInt64
    getter max_path_bytes : Int32

    # *filters*: the compressions that may be undone, out of `gzip`,
    # `bzip2`, `xz`, `lzma`, `zstd`, `lz4`, `compress` and `none` (an
    # uncompressed stream for `decompress`). *max_entries*: how many entries
    # of an archive are looked at (`list`, `read_entry`). *max_entry_bytes*:
    # the size of one entry `read_entry` writes. *max_total_bytes*: what the
    # service decompresses for one command, in total (the bound against
    # decompression bombs; also caps `decompress`). *max_path_bytes*: the
    # length of any single path, owner name or link target.
    def initialize(*, filters : Array(String) = [] of String, @max_entries : Int32 = 0,
                   @max_entry_bytes : UInt64 = 0_u64, @max_total_bytes : UInt64 = 0_u64, @max_path_bytes : Int32 = 4096)
      filters.each do |name|
        raise ArgumentError.new("unknown filter #{name.inspect}") unless ALLOWED_NAMES.includes?(name)
      end
      @filters = filters.dup
    end

    def list(input : IO::FileDescriptor, offset : UInt32, max_entries : UInt32) : Listing
      raise Api::LimitExceeded.new(what: "max_entries") if max_entries < 1
      entries = [] of EntryInfo
      more = false
      budget = 0
      index = 0
      reading(input) do |reader|
        while entry = reader.next_entry
          index += 1
          raise Api::LimitExceeded.new(what: "entries") if index > @max_entries
          check_total(reader, entry)
          next if index <= offset
          if entries.size >= max_entries
            more = true
            break
          end
          cost = ENTRY_OVERHEAD + strings_size(entry)
          if budget + cost > PAGE_BYTES && !entries.empty?
            more = true
            break
          end
          budget += cost
          entries << EntryInfo.from_entry(entry)
        end
      end
      Listing.new(entries, more)
    end

    def decompress(input : IO::FileDescriptor, output : IO::FileDescriptor, filter : String, max_bytes : UInt64) : UInt64
      raise Api::FilterDenied.new(filter: filter) unless @filters.includes?(filter)
      raise Api::LimitExceeded.new(what: "total_bytes") if @max_total_bytes == 0
      limit = Math.min(max_bytes, @max_total_bytes)
      names = filter == "none" ? [] of String : [filter]
      guard do
        ::FreeBSD::Archive::Reader.decompress(input, filters: names) do |reader|
          # libarchive lists a final "none" (the identity layer) after the
          # real ones. Exactly the compression asked for, once: it undoes
          # nested layers, a stream in a stream is not what was asked.
          found = reader.filter_names
          found.pop if found.last? == "none"
          ok = filter == "none" ? found.empty? : (found.size == 1 && found[0].split(' ', 2)[0] == filter)
          raise Api::BadArchive.new unless ok
          copy(reader, output, limit)
        end
      end
    end

    def read_entry(input : IO::FileDescriptor, path : String, output : IO::FileDescriptor, max_bytes : UInt64) : UInt64
      raise Api::LimitExceeded.new(what: "path") if path.bytesize > @max_path_bytes
      raise Api::LimitExceeded.new(what: "entry_bytes") if @max_entry_bytes == 0
      limit = Math.min(max_bytes, @max_entry_bytes)
      index = 0
      reading(input) do |reader|
        while entry = reader.next_entry
          index += 1
          raise Api::LimitExceeded.new(what: "entries") if index > @max_entries
          check_total(reader, entry)
          next unless entry.file? && entry.path == path
          if (size = entry.size) && size.to_u64 > limit
            raise Api::LimitExceeded.new(what: "entry_bytes")
          end
          return copy(reader, output, limit)
        end
      end
      raise Api::NotFound.new(path: path)
    end

    # The reader of *input* with the allowed compressions only; libarchive
    # errors become `BadArchive`.
    private def reading(input : IO::FileDescriptor, & : ::FreeBSD::Archive::Reader ->) : Nil
      guard do
        ::FreeBSD::Archive::Reader.open(input, filters: @filters - ["none"]) { |reader| yield reader }
      end
    end

    private def guard(& : -> T) : T forall T
      yield
    rescue ::FreeBSD::Archive::Error
      raise Api::BadArchive.new
    end

    # Refuses an entry whose data would take the total past the limit,
    # before libarchive decompresses it (to skip or to read it).
    private def check_total(reader : ::FreeBSD::Archive::Reader, entry : ::FreeBSD::Archive::Entry) : Nil
      done = reader.uncompressed_bytes
      declared = Math.max(entry.size || 0_i64, 0_i64)
      if done < 0 || done.to_u64 > @max_total_bytes || declared.to_u64 > @max_total_bytes - done.to_u64
        raise Api::LimitExceeded.new(what: "total_bytes")
      end
      if strings_longest(entry) > @max_path_bytes
        raise Api::LimitExceeded.new(what: "path")
      end
    end

    private def strings_size(entry : ::FreeBSD::Archive::Entry) : Int32
      entry.path.bytesize + (entry.uname.try(&.bytesize) || 0) + (entry.gname.try(&.bytesize) || 0) +
        (entry.symlink_target.try(&.bytesize) || 0)
    end

    private def strings_longest(entry : ::FreeBSD::Archive::Entry) : Int32
      {entry.path.bytesize, entry.uname.try(&.bytesize) || 0, entry.gname.try(&.bytesize) || 0,
       entry.symlink_target.try(&.bytesize) || 0}.max
    end

    # Streams *reader* into *output*: exactly *limit* bytes at most; more
    # data raises `LimitExceeded` (what was written stays). Returns the
    # bytes written.
    private def copy(reader : ::FreeBSD::Archive::Reader, output : IO::FileDescriptor, limit : UInt64) : UInt64
      buffer = Bytes.new(64 * 1024)
      written = 0_u64
      while (count = reader.read(buffer)) > 0
        remaining = limit - written
        if count.to_u64 > remaining
          emit(output, buffer[0, remaining.to_i]) if remaining > 0
          raise Api::LimitExceeded.new(what: "output")
        end
        emit(output, buffer[0, count])
        written += count
        done = reader.uncompressed_bytes
        raise Api::LimitExceeded.new(what: "total_bytes") if done < 0 || done.to_u64 > @max_total_bytes
      end
      output.flush
      written
    rescue IO::Error
      raise Api::OutputFailed.new
    end

    private def emit(output : IO::FileDescriptor, bytes : Bytes) : Nil
      output.write(bytes)
    end
  end
end
