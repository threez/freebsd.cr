module FreeBSD::Fstab
  # A parsed fstab file. Comments, blank lines, lines getfsent(3) rejects
  # and entries you did not change are written back exactly as they were;
  # changed and added entries use the tab separated format.
  class Table
    include Enumerable(Entry)

    # One line of the file: an entry, or text kept as is.
    private class Line
      getter text : String
      getter entry : Entry?
      # Why getfsent(3) rejects the line; nil for entries, comments and
      # blank lines.
      getter invalid : String?

      def initialize(@text : String, @entry : Entry? = nil, @invalid : String? = nil)
      end
    end

    # Where the table was read from; the default for `#write`.
    getter path : String?

    @lines = [] of Line

    def initialize(@path : String? = nil)
    end

    # Parses *text*. A line getfsent(3) would reject is kept and listed in
    # `#rejected`; with *strict* it raises `ParseError` instead. *source*
    # names the text in error messages.
    def self.parse(text : String, *, strict : Bool = false, source : String = "fstab", path : String? = nil) : Table
      table = new(path)
      text.each_line(chomp: true).with_index(1) do |line, number|
        if entry = Entry.parse(line)
          table.@lines << Line.new(line, entry)
        else
          table.@lines << Line.new(line)
        end
      rescue ex : ArgumentError
        raise ParseError.new(source, number, line, ex.message.to_s) if strict
        table.@lines << Line.new(line, nil, ex.message.to_s)
      end
      table.trailing_newline = text.empty? || text.ends_with?('\n')
      table
    end

    # Whether the text ends with a newline (new files do).
    protected property trailing_newline : Bool = true

    # The number of entries.
    def size : Int32
      @lines.count(&.entry)
    end

    # The entries in file order.
    def entries : Array(Entry)
      @lines.compact_map(&.entry)
    end

    def each(& : Entry ->) : Nil
      @lines.each { |line| line.entry.try { |entry| yield entry } }
    end

    # The lines getfsent(3) would skip with a warning, with their (1-based)
    # line numbers.
    def rejected : Array({Int32, String, String})
      result = [] of {Int32, String, String}
      @lines.each_with_index do |line, index|
        if reason = line.invalid
          result << {index + 1, line.text, reason}
        end
      end
      result
    end

    # The entries `mount -a` would handle: not `xx`, swap or `noauto`.
    def mountable : Array(Entry)
      entries.select(&.mountable?)
    end

    # The swap entries.
    def swap : Array(Entry)
      entries.select(&.swap?)
    end

    # The first entry for the mount point *path* (getfsfile(3)).
    def find_file(path : String) : Entry?
      find { |entry| entry.file == path }
    end

    # The first entry for the device or source *spec* (getfsspec(3)).
    def find_spec(spec : String) : Entry?
      find { |entry| entry.spec == spec }
    end

    # Appends *entry*; returns it.
    def add(entry : Entry) : Entry
      @lines << Line.new("", entry)
      entry
    end

    # Replaces the entry for the same mount point (`file`) in place, or
    # appends *entry* when there is none. Swap entries are matched by spec
    # instead, as they all have the mount point `none`.
    def set(entry : Entry) : Entry
      index = @lines.index do |line|
        other = line.entry
        other && (entry.swap? ? other.spec == entry.spec : other.file == entry.file)
      end
      if index
        @lines[index] = Line.new("", entry)
      else
        add(entry)
      end
      entry
    end

    # Removes the entries for the mount point (or, for swap, the spec)
    # *file*. Returns whether any was removed.
    def delete(file : String) : Bool
      before = @lines.size
      @lines.reject! do |line|
        entry = line.entry
        !entry.nil? && (entry.swap? ? entry.spec == file : entry.file == file)
      end
      @lines.size != before
    end

    # The text of the file.
    def to_s(io : IO) : Nil
      @lines.each_with_index do |line, index|
        entry = line.entry
        io << (entry ? entry.to_line : line.text)
        io << '\n' if index < @lines.size - 1 || trailing_newline
      end
    end

    # Writes the table to *path* (default: where it was read from) unless
    # the file already holds that text; atomic, keeps mode and owner of an
    # existing file. Returns true when the file was written. A symlink at the
    # path raises `SafeFS::SymlinkError` (it would be replaced, not
    # followed); pass `follow_symlinks: true` for a link you trust, which
    # writes the file it points to. The text is validated first: an entry
    # with a blank, `#` or newline in `vfstype` or an option raises
    # `ArgumentError` and nothing is written.
    def write(path : String? = nil, mode : (Int32 | ::File::Permissions)? = nil, *, follow_symlinks : Bool = false) : Bool
      target = path || @path || raise Error.new("no path to write the fstab to")
      AtomicFile.write_if_changed(target, to_s, mode, follow_symlinks: follow_symlinks)
    end
  end
end
