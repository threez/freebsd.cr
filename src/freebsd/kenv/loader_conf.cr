require "../atomic_file"

module FreeBSD::Kenv
  # A loader.conf(5) style file (`/boot/loader.conf`, `/boot/loader.conf.local`,
  # `/boot/loader.conf.d/*.conf`): `name="value"` lines with `#` comments.
  # Edits keep every other line (comments, blank lines, order) as it was,
  # so a file can be changed in place and written only when it differs.
  #
  # ```
  # FreeBSD::Kenv::LoaderConf.update("/boot/loader.conf") do |conf|
  #   conf.set("kern.racct.enable", "1")
  #   conf.unset("hw.vtnet.csum_disable")
  # end # => true when the file changed
  # ```
  #
  # This only edits the file. To change the running kernel use
  # `Kenv.set`; most tunables only take effect at the next boot.
  class LoaderConf
    ASSIGNMENT = /\A\s*([A-Za-z0-9_.\-\[\]]+)\s*=\s*(.*?)\s*\z/

    # The lines of the file, without their newlines.
    getter lines : Array(String)

    def initialize(text : String = "")
      @lines = text.empty? ? [] of String : text.chomp.split('\n')
    end

    # Parses *text*.
    def self.parse(text : String) : LoaderConf
      new(text)
    end

    # Reads *path*; a missing file is an empty configuration.
    def self.read(path : String) : LoaderConf
      new(File.exists?(path) ? File.read(path) : "")
    end

    # Reads *path*, yields the configuration for editing and writes it
    # back only when it changed (see `AtomicFile`). Returns true when the
    # file was written.
    def self.update(path : String, mode : (Int32 | File::Permissions)? = nil, & : LoaderConf ->) : Bool
      conf = read(path)
      before = conf.to_s
      yield conf
      text = conf.to_s
      return false if text == before # unchanged (and not created when missing)
      AtomicFile.write_if_changed(path, text, mode)
    end

    # The value of *name* (the last assignment wins, as in the loader), or
    # nil.
    def get?(name : String) : String?
      result = nil
      @lines.each do |line|
        if parsed = self.class.assignment(line)
          result = parsed[1] if parsed[0] == name
        end
      end
      result
    end

    def [](name : String) : String
      get?(name) || raise KeyError.new("Missing loader.conf variable #{name.inspect}")
    end

    def []?(name : String) : String?
      get?(name)
    end

    # All variables, later assignments overriding earlier ones.
    def to_h : Hash(String, String)
      result = {} of String => String
      @lines.each do |line|
        if parsed = self.class.assignment(line)
          result[parsed[0]] = parsed[1]
        end
      end
      result
    end

    # Sets *name* to *value*, rewriting its assignment in place (the last
    # one, dropping earlier duplicates; a trailing comment on a rewritten
    # line is lost) or appending a new line. Setting the value a variable
    # already has changes nothing. Returns true when the configuration
    # changed.
    def set(name : String, value : String) : Bool
      if value.includes?('"') || value.includes?('\n') || value.includes?('\0')
        raise InvalidError.new("set", "loader.conf value for #{name} cannot contain quotes, newlines or NUL")
      end
      unless name.matches?(/\A[A-Za-z0-9_.\-\[\]]+\z/)
        raise InvalidError.new("set", "invalid loader.conf variable name #{name.inspect}")
      end
      line = "#{name}=\"#{value}\""
      indexes = assignment_indexes(name)
      if last = indexes.last?
        same = self.class.assignment(@lines[last]).try(&.[1]) == value
        return false if same && indexes.size == 1 # keeps the line and its comment
        changed = true
        indexes[0...-1].reverse_each { |index| @lines.delete_at(index) }
        @lines[last - (indexes.size - 1)] = line
        changed
      else
        @lines << line
        true
      end
    end

    # Removes every assignment of *name*. Returns true when there was one.
    def unset(name : String) : Bool
      indexes = assignment_indexes(name)
      indexes.reverse_each { |index| @lines.delete_at(index) }
      !indexes.empty?
    end

    def to_s(io : IO) : Nil
      @lines.each { |line| io << line << '\n' }
    end

    # Writes to *path* if the content differs (see `AtomicFile`); returns
    # true when written.
    def write(path : String, mode : (Int32 | File::Permissions)? = nil) : Bool
      AtomicFile.write_if_changed(path, to_s, mode)
    end

    # `{name, value}` of an assignment line, or nil for comments, blank
    # and malformed lines. Quoted values end at the closing quote; bare
    # values at a whitespace-separated `#`.
    def self.assignment(line : String) : {String, String}?
      return if line.lstrip.starts_with?('#')
      match = ASSIGNMENT.match(line) || return
      name = match[1]
      rest = match[2]
      if rest.starts_with?('"')
        closing = rest.index('"', 1) || return
        {name, rest[1...closing]}
      else
        {name, rest.sub(/\s+#.*\z/, "")}
      end
    end

    private def assignment_indexes(name : String) : Array(Int32)
      indexes = [] of Int32
      @lines.each_with_index do |line, index|
        if parsed = self.class.assignment(line)
          indexes << index if parsed[0] == name
        end
      end
      indexes
    end
  end
end
