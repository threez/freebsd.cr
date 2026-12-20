module FreeBSD::Archive
  # Archive formats `Writer` can produce.
  enum Format
    Iso9660
    # POSIX pax (restricted), what bsdtar writes by default.
    Tar
    Ustar
    Cpio
    Zip
  end

  # Compression applied on top of the archive format.
  enum Compression
    None
    Gzip
    Bzip2
    Xz
    Zstd
  end

  # Writes an archive to an `IO` from entries given in memory or as IOs.
  #
  # ```
  # io = IO::Memory.new
  # FreeBSD::Archive::Writer.iso9660(io, volume_id: "cidata") do |iso|
  #   iso.add_file("meta-data", "instance-id: x\n")
  #   iso.add_directory("extra")
  # end
  # ```
  #
  # The ISO 9660 writer of libarchive buffers the image in a temporary file
  # (in `TMPDIR`, or /var/tmp, /tmp) until `#close`, then streams it to the
  # IO. Entries must be added with parent directories first, but
  # directories are created implicitly for the paths of files.
  class Writer
    BLOCK_SIZE = 10240

    # :nodoc:
    class Sink
      getter io : IO
      property error : Exception?

      def initialize(@io : IO)
      end
    end

    {% if flag?(:freebsd) %}
      @handle : LibArchive::Handle
      @sink : Sink
      @box : Void*
      @closed = false

      # *options* is a libarchive option string (`"iso9660:volume-id=x,!joliet"`),
      # see archive_write_set_options(3).
      def initialize(io : IO, format : Format, *, compression : Compression = Compression::None,
                     options : String? = nil)
        @sink = Sink.new(io)
        @box = Box(Sink).box(@sink)
        @handle = LibArchive.archive_write_new
        raise WriteError.new("archive_write_new failed") if @handle.null?
        begin
          configure(format, compression, options)
        rescue ex
          LibArchive.archive_write_free(@handle)
          @closed = true
          raise ex
        end
      end

      private def configure(format : Format, compression : Compression, options : String?) : Nil
        check(case format
        in .iso9660? then LibArchive.archive_write_set_format_iso9660(@handle)
        in .tar?     then LibArchive.archive_write_set_format_pax_restricted(@handle)
        in .ustar?   then LibArchive.archive_write_set_format_ustar(@handle)
        in .cpio?    then LibArchive.archive_write_set_format_cpio(@handle)
        in .zip?     then LibArchive.archive_write_set_format_zip(@handle)
        end, "set format")
        check(case compression
        in .none? then LibArchive.archive_write_add_filter_none(@handle)
        in .gzip? then LibArchive.archive_write_add_filter_gzip(@handle)
        in .bzip2? then LibArchive.archive_write_add_filter_bzip2(@handle)
        in .xz?   then LibArchive.archive_write_add_filter_xz(@handle)
        in .zstd? then LibArchive.archive_write_add_filter_zstd(@handle)
        end, "set compression")
        # No zero padding of the last block: a zstd stream followed by
        # zeros reads back as truncated.
        LibArchive.archive_write_set_bytes_in_last_block(@handle, 1)
        if options
          rc = LibArchive.archive_write_set_options(@handle, options)
          if rc < LibArchive::ARCHIVE_OK
            text = Archive.str(LibArchive.archive_error_string(@handle)) || "unknown option"
            raise OptionError.new("archive options #{options.inspect}: #{text}", LibArchive.archive_errno(@handle))
          end
        end
        write_callback = LibArchive::WriteCallback.new do |a, data, buffer, length|
          sink = Box(Sink).unbox(data)
          begin
            sink.io.write(Slice.new(buffer.as(UInt8*), length))
            length.to_i64
          rescue ex
            sink.error = ex
            LibArchive.archive_set_error(a, Errno::EIO.value, "%s", ex.message || ex.class.name)
            -1_i64
          end
        end
        close_callback = LibArchive::CloseCallback.new { |_a, _d| 0 }
        check(LibArchive.archive_write_open(@handle, @box, Pointer(Void).null, write_callback, close_callback), "open")
      end

      # Adds a regular file with in-memory content. Parent directories of
      # *path* are created by the format as needed.
      def add_file(path : String, content : String | Bytes, *, mode : Int = 0o644,
                   mtime : Time = Time.utc, uid : Int = 0, gid : Int = 0) : Nil
        bytes = content.is_a?(String) ? content.to_slice : content
        write_header(path, EntryType::File, mode, mtime, uid, gid, bytes.size.to_i64)
        write_data(bytes)
      end

      # Adds a regular file of *size* bytes read from *io* (exactly *size*).
      def add_file(path : String, size : Int, io : IO, *, mode : Int = 0o644,
                   mtime : Time = Time.utc, uid : Int = 0, gid : Int = 0) : Nil
        write_header(path, EntryType::File, mode, mtime, uid, gid, size.to_i64)
        buffer = Bytes.new(64 * 1024)
        remaining = size.to_i64
        while remaining > 0
          count = io.read(buffer[0, Math.min(buffer.size.to_i64, remaining)])
          raise WriteError.new("#{path}: source ended #{remaining} bytes early") if count == 0
          write_data(buffer[0, count])
          remaining -= count
        end
      end

      # Adds a directory.
      def add_directory(path : String, *, mode : Int = 0o755, mtime : Time = Time.utc,
                        uid : Int = 0, gid : Int = 0) : Nil
        write_header(path, EntryType::Directory, mode, mtime, uid, gid, 0_i64)
      end

      # Adds a symbolic link (needs Rock Ridge in ISO 9660 images).
      def add_symlink(path : String, target : String, *, mtime : Time = Time.utc,
                      uid : Int = 0, gid : Int = 0) : Nil
        write_header(path, EntryType::Symlink, 0o777, mtime, uid, gid, 0_i64, target)
      end

      # Finishes the archive (for ISO 9660, writes the whole image) and
      # releases the handle. Does not close the sink IO. Idempotent.
      def close : Nil
        return if @closed
        @closed = true
        rc = LibArchive.archive_write_close(@handle)
        error = rc < LibArchive::ARCHIVE_WARN ? failure("close") : nil
        LibArchive.archive_write_free(@handle)
        raise error if error
      end

      def closed? : Bool
        @closed
      end

      def finalize
        unless @closed
          @closed = true
          LibArchive.archive_write_free(@handle)
        end
      end

      private def write_header(path : String, type : EntryType, mode : Int, mtime : Time,
                               uid : Int, gid : Int, size : Int64, symlink : String? = nil) : Nil
        raise WriteError.new("Archive::Writer is closed") if @closed
        entry = LibArchive.archive_entry_new
        begin
          LibArchive.archive_entry_set_pathname(entry, path)
          LibArchive.archive_entry_set_filetype(entry, case type
          when .directory? then LibArchive::AE_IFDIR
          when .symlink?   then LibArchive::AE_IFLNK
          else                  LibArchive::AE_IFREG
          end)
          LibArchive.archive_entry_set_perm(entry, mode.to_u32)
          LibArchive.archive_entry_set_size(entry, size)
          LibArchive.archive_entry_set_uid(entry, uid.to_i64)
          LibArchive.archive_entry_set_gid(entry, gid.to_i64)
          LibArchive.archive_entry_set_symlink(entry, symlink) if symlink
          seconds = mtime.to_unix
          {% for field in %w[mtime atime ctime birthtime] %}
            LibArchive.archive_entry_set_{{ field.id }}(entry, seconds, 0)
          {% end %}
          check(LibArchive.archive_write_header(@handle, entry), "write header #{path}")
        ensure
          LibArchive.archive_entry_free(entry)
        end
      end

      private def write_data(bytes : Bytes) : Nil
        return if bytes.empty?
        count = LibArchive.archive_write_data(@handle, bytes.to_unsafe.as(Void*), bytes.size)
        raise failure("write data") if count < 0
      end

      private def check(rc : Int, what : String) : Nil
        raise failure(what) if rc < LibArchive::ARCHIVE_WARN
      end

      private def failure(what : String) : WriteError
        text = Archive.str(LibArchive.archive_error_string(@handle)) || "unknown error"
        WriteError.new("archive #{what}: #{text}", LibArchive.archive_errno(@handle), @sink.error)
      end
    {% else %}
      def initialize(io : IO, format : Format, *, compression : Compression = Compression::None,
                     options : String? = nil)
        raise UnsupportedPlatformError.new
      end

      def add_file(path : String, content : String | Bytes, *, mode : Int = 0o644,
                   mtime : Time = Time.utc, uid : Int = 0, gid : Int = 0) : Nil
        raise UnsupportedPlatformError.new
      end

      def add_directory(path : String, *, mode : Int = 0o755, mtime : Time = Time.utc,
                        uid : Int = 0, gid : Int = 0) : Nil
        raise UnsupportedPlatformError.new
      end

      def close : Nil
      end
    {% end %}

    # Opens a writer, yields it and `#close`s it (which finishes the
    # archive) when the block returns. When the block raises, the handle
    # is released without writing the trailer.
    def self.open(io : IO, format : Format, *, compression : Compression = Compression::None,
                  options : String? = nil, & : Writer ->)
      writer = new(io, format, compression: compression, options: options)
      begin
        yield writer
      rescue ex
        writer.abort
        raise ex
      end
      writer.close
    end

    # An ISO 9660 image. *volume_id* is limited to 32 bytes; Rock Ridge
    # (POSIX names, modes, symlinks) is on by default, Joliet off. *options*
    # are appended (e.g. `"iso-level=3"`).
    def self.iso9660(io : IO, *, volume_id : String? = nil, rock_ridge : Bool = true,
                     joliet : Bool = false, options : String? = nil) : Writer
      new(io, Format::Iso9660, options: iso9660_options(volume_id, rock_ridge, joliet, options))
    end

    # ditto, yielding the writer and closing it afterwards.
    def self.iso9660(io : IO, *, volume_id : String? = nil, rock_ridge : Bool = true,
                     joliet : Bool = false, options : String? = nil, & : Writer ->)
      open(io, Format::Iso9660, options: iso9660_options(volume_id, rock_ridge, joliet, options)) do |writer|
        yield writer
      end
    end

    # The libarchive option string for an iso9660 writer.
    def self.iso9660_options(volume_id : String?, rock_ridge : Bool, joliet : Bool, extra : String? = nil) : String
      parts = [] of String
      if volume_id
        raise OptionError.new("volume id is limited to 32 bytes: #{volume_id.inspect}") if volume_id.bytesize > 32
        raise OptionError.new("volume id must not contain ',': #{volume_id.inspect}") if volume_id.includes?(',')
        parts << "iso9660:volume-id=#{volume_id}"
      end
      parts << "iso9660:#{rock_ridge ? "" : "!"}rockridge"
      parts << "iso9660:#{joliet ? "" : "!"}joliet"
      parts << extra if extra
      parts.join(',')
    end

    # Releases the handle without finishing the archive.
    def abort : Nil
      {% if flag?(:freebsd) %}
        return if @closed
        @closed = true
        LibArchive.archive_write_free(@handle)
      {% end %}
    end
  end
end
