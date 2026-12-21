module FreeBSD::Archive
  # Reads an archive from an `IO`. All formats (tar, cpio, zip, 7z, ISO
  # 9660, ar, ...) libarchive supports are detected automatically, and these
  # compressions: gzip, bzip2, xz, lzma, zstd, lz4 and compress(1) (`.Z`).
  # Compressions that libarchive implements by running an external program
  # (`lrzip`, `grzip`, `lzop`, found through `PATH`) are **not** enabled,
  # because the input may be untrusted: it would pick which helper runs.
  #
  # A reader is itself an `IO` for the data of the current entry: call
  # `#next_entry`, then read. Moving on skips what was not read.
  #
  # ```
  # FreeBSD::Archive::Reader.open(io) do |archive|
  #   while entry = archive.next_entry
  #     puts "#{entry.path}: #{archive.gets_to_end.bytesize} bytes" if entry.file?
  #   end
  # end
  # ```
  #
  # With `raw: true` the input is treated as one compressed (or plain)
  # stream and yields a single entry named `"data"` holding the
  # decompressed bytes: `xz -dc` as a reader (see `Reader.decompress`).
  class Reader < IO
    BLOCK_SIZE = 64 * 1024
    # The decompressions built into libarchive that a reader can enable
    # (`filters:`); all of them by default.
    FILTER_NAMES = ["gzip", "bzip2", "xz", "lzma", "zstd", "lz4", "compress"]

    # State shared with the C read callback; boxed so it can be handed to C.
    # :nodoc:
    class Source
      getter io : IO
      getter buffer : Bytes
      property error : Exception?

      def initialize(@io : IO, size : Int32)
        @buffer = Bytes.new(size)
      end
    end

    {% if flag?(:freebsd) %}
      @handle : LibArchive::Handle
      @source : Source
      @box : Void*
      @closed = false
      @eof = false
      @entry_open = false

      # The decompressors that are part of libarchive itself. Deliberately
      # not `archive_read_support_filter_all`, which also registers the ones
      # that fork and exec a helper program found through `PATH`
      # (`lrzip`, `grzip`, `lzop`, and `lzip` when built without liblzma).
      #
      # With *names* (a subset of `FILTER_NAMES`) only those are enabled; an
      # unknown name raises `ArgumentError`. `nil` enables all of them.
      # :nodoc:
      def self.enable_filters(handle : LibArchive::Handle, names : Enumerable(String)? = nil) : Nil
        wanted = names ? names.to_a : FILTER_NAMES
        wanted.each do |name|
          case name
          when "gzip"     then LibArchive.archive_read_support_filter_gzip(handle)
          when "bzip2"    then LibArchive.archive_read_support_filter_bzip2(handle)
          when "xz"       then LibArchive.archive_read_support_filter_xz(handle)
          when "lzma"     then LibArchive.archive_read_support_filter_lzma(handle)
          when "zstd"     then LibArchive.archive_read_support_filter_zstd(handle)
          when "lz4"      then LibArchive.archive_read_support_filter_lz4(handle)
          when "compress" then LibArchive.archive_read_support_filter_compress(handle)
          else
            raise ArgumentError.new("unknown filter #{name.inspect}")
          end
        end
      end

      # Opens the archive in *io* (read from its current position).
      # `raw` treats it as a single stream instead of an archive.
      # Raises `ReadError` when libarchive cannot start (it reads the
      # first block here, so an I/O error on *io* shows up as well).
      #
      # *filters* limits the decompressions that are tried (see
      # `FILTER_NAMES`): input in any other compression is not undone.
      def initialize(io : IO, *, raw : Bool = false, block_size : Int32 = BLOCK_SIZE, filters : Enumerable(String)? = nil)
        @source = Source.new(io, block_size)
        @box = Box(Source).box(@source)
        @handle = LibArchive.archive_read_new
        raise ReadError.new("archive_read_new failed") if @handle.null?
        Reader.enable_filters(@handle, filters)
        if raw
          LibArchive.archive_read_support_format_raw(@handle)
        else
          LibArchive.archive_read_support_format_all(@handle)
        end
        read_callback = LibArchive::ReadCallback.new do |a, data, buffer|
          source = Box(Source).unbox(data)
          begin
            count = source.io.read(source.buffer)
            buffer.value = source.buffer.to_unsafe.as(Void*)
            count.to_i64
          rescue ex
            source.error = ex
            LibArchive.archive_set_error(a, Errno::EIO.value, "%s", ex.message || ex.class.name)
            -1_i64
          end
        end
        close_callback = LibArchive::CloseCallback.new { |_a, _d| 0 }
        rc = LibArchive.archive_read_open(@handle, @box, Pointer(Void).null, read_callback, close_callback)
        if rc < LibArchive::ARCHIVE_WARN
          error = failure("open")
          LibArchive.archive_read_free(@handle)
          @closed = true
          raise error
        end
      end

      # The raw stream of *io*, decompressed, as an `IO` (the one entry of
      # a `raw: true` reader, already positioned on it).
      #
      # Input that is not compressed at all is passed through as is
      # (libarchive's raw format); give *filter* (`"xz"`, `"zstd"`, ...) to
      # raise `ReadError` unless that compression was found.
      def self.decompress(io : IO, *, filter : String? = nil, block_size : Int32 = BLOCK_SIZE,
                          filters : Enumerable(String)? = nil) : Reader
        reader = new(io, raw: true, block_size: block_size, filters: filters)
        begin
          reader.next_entry || raise ReadError.new("no data in stream")
          if filter && !reader.filter_names.includes?(filter)
            raise ReadError.new("not #{filter} compressed (found: #{reader.filter_names.join(", ")})")
          end
        rescue ex
          reader.close
          raise ex
        end
        reader
      end

      # Yields the decompressed stream of *io*.
      def self.decompress(io : IO, *, filter : String? = nil, block_size : Int32 = BLOCK_SIZE,
                          filters : Enumerable(String)? = nil, & : Reader ->)
        reader = decompress(io, filter: filter, block_size: block_size, filters: filters)
        begin
          yield reader
        ensure
          reader.close
        end
      end

      # Moves to the next entry and returns its header, nil at the end
      # of the archive. Unread data of the previous entry is skipped.
      def next_entry : Entry?
        check_open
        return if @eof
        rc = LibArchive.archive_read_next_header(@handle, out handle)
        case rc
        when LibArchive::ARCHIVE_EOF
          @eof = true
          @entry_open = false
          nil
        when LibArchive::ARCHIVE_OK, LibArchive::ARCHIVE_WARN
          @entry_open = true
          Entry.from_handle(handle)
        else
          @eof = true
          raise failure("read header")
        end
      end

      # Yields every remaining entry; read its data from the reader inside
      # the block.
      def each_entry(& : Entry ->) : Nil
        while entry = next_entry
          yield entry
        end
      end

      # Reads data of the current entry; 0 at its end.
      def read(slice : Bytes) : Int32
        check_open
        return 0 if slice.empty? || !@entry_open
        count = LibArchive.archive_read_data(@handle, slice.to_unsafe.as(Void*), slice.size)
        raise failure("read data") if count < 0
        count.to_i32
      end

      def write(slice : Bytes) : NoReturn
        raise IO::Error.new("Archive::Reader is read-only")
      end

      # The format libarchive detected (`"POSIX pax interchange format"`,
      # `"raw"`, ...), after the first `#next_entry`.
      def format_name : String
        check_open
        Archive.str(LibArchive.archive_format_name(@handle)) || ""
      end

      # The compressions libarchive undid, outermost first
      # (`["xz"]`, `["zstd"]`, `["none"]`), after the first `#next_entry`.
      def filter_names : Array(String)
        check_open
        (0...LibArchive.archive_filter_count(@handle)).map do |index|
          Archive.str(LibArchive.archive_filter_name(@handle, index)) || ""
        end
      end

      # The bytes the format layer consumed so far, i.e. after
      # decompression and including data that was skipped, not read. Use it
      # to cap what a decompression bomb costs while only listing entries.
      def uncompressed_bytes : Int64
        check_open
        LibArchive.archive_filter_bytes(@handle, 0)
      end

      # Releases the libarchive handle. Does not close the source IO.
      def close : Nil
        return if @closed
        @closed = true
        LibArchive.archive_read_free(@handle)
        @source.error = nil
      end

      def closed? : Bool
        @closed
      end

      def finalize
        close
      end

      private def check_open
        raise IO::Error.new("Archive::Reader is closed") if @closed
      end

      private def failure(what : String) : ReadError
        text = Archive.str(LibArchive.archive_error_string(@handle)) || "unknown error"
        cause = @source.error
        ReadError.new("archive #{what}: #{text}", LibArchive.archive_errno(@handle), cause)
      end
    {% else %}
      def initialize(io : IO, *, raw : Bool = false, block_size : Int32 = BLOCK_SIZE, filters : Enumerable(String)? = nil)
        raise UnsupportedPlatformError.new
      end

      def self.decompress(io : IO, *, filter : String? = nil, block_size : Int32 = BLOCK_SIZE,
                          filters : Enumerable(String)? = nil) : Reader
        raise UnsupportedPlatformError.new
      end

      def uncompressed_bytes : Int64
        raise UnsupportedPlatformError.new
      end

      def next_entry : Entry?
        raise UnsupportedPlatformError.new
      end

      def each_entry(& : Entry ->) : Nil
        raise UnsupportedPlatformError.new
      end

      def read(slice : Bytes) : Int32
        raise UnsupportedPlatformError.new
      end

      def write(slice : Bytes) : NoReturn
        raise UnsupportedPlatformError.new
      end

      def close : Nil
      end
    {% end %}

    # Opens *io*, yields the reader and closes it afterwards.
    def self.open(io : IO, *, raw : Bool = false, block_size : Int32 = BLOCK_SIZE,
                  filters : Enumerable(String)? = nil, & : Reader ->)
      reader = new(io, raw: raw, block_size: block_size, filters: filters)
      begin
        yield reader
      ensure
        reader.close
      end
    end
  end
end
