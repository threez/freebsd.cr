module FreeBSD::RC
  # Read and write rc.conf style files like sysrc(8), without a shell.
  #
  # Only lines of the form `NAME="value"` (also `NAME=value`,
  # `NAME='value'`, `NAME+="more"`) followed by nothing or a comment are
  # understood; everything else is kept as it is and ignored when reading.
  # Values are taken literally: `$var` and backticks are *not* expanded.
  # Quoted values may span lines.
  #
  # Every method takes `root:`, a prefix for jails and mounted disks:
  # `file: "/etc/rc.conf", root: "/jails/web"` is `/jails/web/etc/rc.conf`.
  #
  # ```
  # FreeBSD::RC::Conf.set("sshd_enable", "YES")                      # => true
  # FreeBSD::RC::Conf.set("sshd_enable", "YES")                      # => false
  # FreeBSD::RC::Conf.get("sshd_enable")                             # => "YES"
  # FreeBSD::RC::Conf.set("unbound_flags", "-v", service: "unbound") # /etc/rc.conf.d/unbound
  # FreeBSD::RC::Conf.enabled?("sshd", root: "/jails/web")
  # FreeBSD::RC::Conf.delete("sshd_enable") # => true
  # ```
  module Conf
    DEFAULT_FILE     = "/etc/rc.conf"
    DEFAULTS_FILE    = "/etc/defaults/rc.conf"
    CONF_D           = "rc.conf.d"
    DEFAULT_FILES    = "/etc/rc.conf /etc/rc.conf.local"
    DEFAULT_LOCALDIR = "/usr/local/etc/rc.d"

    # One parsed assignment: its place in the text (`start...stop`, whole
    # lines including the newline) and its value.
    struct Assignment
      getter name : String
      getter value : String
      getter? append : Bool
      getter start : Int32
      getter stop : Int32

      def initialize(@name : String, @value : String, @append : Bool, @start : Int32, @stop : Int32)
      end
    end

    NAME_RE = /\A[A-Za-z_][A-Za-z0-9_]*\z/
    LINE_RE = /\A[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)(\+?)=/

    # The value of *name* in rc.conf file *file* (under *root*) alone:
    # nil when unset or the file is missing. Use `lookup` for the value
    # rc.subr would see.
    def self.get(name : String, file : String = DEFAULT_FILE, root : String = "/") : String?
      check_name(name)
      read(file, root)[name]?
    end

    # Writes `name="value"` into *file* (replacing an existing assignment in
    # place, appending a new one otherwise). Returns true when the file
    # changed; nothing is written when the effective value is already
    # *value*. The file's mode is kept (0644 for a new file, parent
    # directories are created) and it is replaced atomically.
    #
    # With `service:` the file is `/etc/rc.conf.d/<service>`.
    def self.set(name : String, value : String, file : String = DEFAULT_FILE, root : String = "/", service : String? = nil) : Bool
      check_name(name)
      raise InvalidNameError.new("rc.conf value for #{name} contains a NUL byte") if value.includes?('\0')
      path = resolve(file, root, service)
      text = File.exists?(path) ? File.read(path) : ""
      assignments = parse(text).select { |item| item.name == name }
      line = "#{name}=#{quote(value)}\n"

      if assignments.empty?
        text += "\n" unless text.empty? || text.ends_with?('\n')
        updated = text + line
      else
        return false if effective(assignments) == value
        updated = splice(text, assignments, line)
      end
      write(path, updated)
    end

    # Removes every assignment of *name* from *file*. Returns true when
    # something was removed.
    def self.delete(name : String, file : String = DEFAULT_FILE, root : String = "/", service : String? = nil) : Bool
      check_name(name)
      path = resolve(file, root, service)
      return false unless File.file?(path)
      text = File.read(path)
      assignments = parse(text).select { |item| item.name == name }
      return false if assignments.empty?
      write(path, splice(text, assignments, ""))
    end

    # The effective variables of one file.
    def self.read(file : String = DEFAULT_FILE, root : String = "/") : Hash(String, String)
      path = path_in(root, file)
      return {} of String => String unless File.file?(path)
      apply(parse(File.read(path)), {} of String => String)
    end

    # All variables the way rc.subr sees them for *service*: the defaults
    # (`/etc/defaults/rc.conf`), the files in `rc_conf_files`
    # (`/etc/rc.conf`, `/etc/rc.conf.local`) and, with *service*,
    # `rc.conf.d/<service>` in `/etc` and the `local_startup` directories
    # (a file, or a directory of files).
    def self.load(root : String = "/", service : String? = nil) : Hash(String, String)
      vars = read(DEFAULTS_FILE, root)
      files = (vars["rc_conf_files"]? || DEFAULT_FILES).split
      files.each { |file| apply_file(vars, file, root) }
      # rc.subr re-reads the list when the files redefined it.
      if (changed = vars["rc_conf_files"]?) && changed.split != files
        vars = read(DEFAULTS_FILE, root)
        changed.split.each { |file| apply_file(vars, file, root) }
      end
      if service
        check_service(service)
        (["/etc"] + local_dirs(vars)).each do |dir|
          base = path_in(root, File.join(dir, CONF_D, service))
          if File.file?(base)
            apply_file(vars, base, "/")
          elsif File.directory?(base)
            Dir.children(base).sort!.each { |entry| apply_file(vars, File.join(base, entry), "/") }
          end
        end
      end
      vars
    end

    # The effective value of *name* (see `load`).
    def self.lookup(name : String, root : String = "/", service : String? = nil) : String?
      check_name(name)
      load(root, service)[name]?
    end

    # The variable that enables *service*: `<service>_enable` with `-` and
    # `.` turned into `_`.
    def self.rcvar(service : String) : String
      check_service(service)
      "#{service.tr("-.", "__")}_enable"
    end

    # True when *rcvar* (default `<service>_enable`) is `YES`, `TRUE`, `ON`
    # or `1`, in any case, in the rc.conf files or the service's rc.conf.d
    # file under *root*.
    def self.enabled?(service : String, root : String = "/", rcvar : String? = nil) : Bool
      var = rcvar || self.rcvar(service)
      truthy?(lookup(var, root, service))
    end

    # rc.subr's `checkyesno`.
    def self.truthy?(value : String?) : Bool
      !!value && value.downcase.in?("yes", "true", "on", "1")
    end

    # The sysrc quoting of *value*: double quotes, with `\`, `"`, `$` and
    # backticks escaped.
    def self.quote(value : String) : String
      String.build do |io|
        io << '"'
        value.each_char do |char|
          io << '\\' if char.in?('\\', '"', '$', '`')
          io << char
        end
        io << '"'
      end
    end

    # Parses *text* into its assignments, in file order. Lines that are
    # not plain assignments are skipped.
    def self.parse(text : String) : Array(Assignment)
      result = [] of Assignment
      pos = 0
      size = text.bytesize
      while pos < size
        eol = text.byte_index('\n'.ord.to_u8, pos) || size
        line = text.byte_slice(pos, eol - pos)
        if (match = LINE_RE.match(line)) && (parsed = scan_value(text, pos + match[0].bytesize, size))
          value, after = parsed
          after_eol = text.byte_index('\n'.ord.to_u8, after) || size
          if comment_or_blank?(text.byte_slice(after, after_eol - after))
            stop = Math.min(after_eol + 1, size)
            result << Assignment.new(match[1], value, match[2] == "+", pos, stop)
            pos = stop
            next
          end
        end
        pos = Math.min(eol + 1, size)
      end
      result
    end

    private def self.comment_or_blank?(rest : String) : Bool
      stripped = rest.lstrip(" \t")
      stripped.empty? || stripped.starts_with?('#')
    end

    # Reads a double quoted string body from *pos* (after the opening
    # quote) into *out*; returns the position after the closing quote.
    private def self.scan_double_quoted(bytes : Bytes, pos : Int32, size : Int32, io : IO) : Int32?
      while pos < size
        char = bytes[pos]
        return pos + 1 if char == '"'.ord
        nxt = pos + 1 < size ? bytes[pos + 1] : nil
        if char == '\\'.ord && nxt && nxt.in?('\\'.ord, '"'.ord, '$'.ord, '`'.ord)
          io.write_byte(nxt)
          pos += 2
        elsif char == '\\'.ord && nxt == '\n'.ord
          pos += 2
        else
          io.write_byte(char)
          pos += 1
        end
      end
      nil
    end

    # Reads one shell word at byte *pos*; returns {value, byte position
    # after it} or nil on an unterminated quote.
    private def self.scan_value(text : String, pos : Int32, size : Int32) : {String, Int32}?
      bytes = text.to_slice
      buffer = IO::Memory.new
      while pos < size
        byte = bytes[pos]
        case byte
        when '"'.ord
          pos = scan_double_quoted(bytes, pos + 1, size, buffer) || return
        when '\''.ord
          pos += 1
          close = text.byte_index('\''.ord.to_u8, pos)
          return unless close
          buffer.write(bytes[pos, close - pos])
          pos = close + 1
        when ' '.ord, '\t'.ord, '\n'.ord
          break
        when '\\'.ord
          if pos + 1 < size
            buffer.write_byte(bytes[pos + 1]) unless bytes[pos + 1] == '\n'.ord
            pos += 2
          else
            pos += 1
          end
        else
          buffer.write_byte(byte)
          pos += 1
        end
      end
      {buffer.to_s, pos}
    end

    private def self.effective(assignments : Array(Assignment)) : String
      value = ""
      assignments.each { |item| value = item.append? ? value + item.value : item.value }
      value
    end

    private def self.apply(assignments : Array(Assignment), vars : Hash(String, String)) : Hash(String, String)
      assignments.each do |item|
        vars[item.name] = item.append? ? (vars[item.name]? || "") + item.value : item.value
      end
      vars
    end

    private def self.apply_file(vars : Hash(String, String), file : String, root : String) : Nil
      path = path_in(root, file)
      apply(parse(File.read(path)), vars) if File.file?(path)
    end

    # The first assignment is replaced by *line*, the others are removed.
    private def self.splice(text : String, assignments : Array(Assignment), line : String) : String
      bytes = text.to_slice
      String.build do |io|
        pos = 0
        assignments.each_with_index do |item, index|
          io.write(bytes[pos, item.start - pos])
          io << line if index == 0
          pos = item.stop
        end
        io.write(bytes[pos, bytes.size - pos])
      end
    end

    private def self.write(path : String, content : String) : Bool
      Dir.mkdir_p(File.dirname(path))
      AtomicFile.write_if_changed(path, content)
    end

    # The `local_startup` directories (`${_localbase}` is /usr/local).
    # :nodoc:
    def self.local_dirs(vars : Hash(String, String)) : Array(String)
      raw = vars["local_startup"]? || DEFAULT_LOCALDIR
      raw.gsub("${_localbase}", "/usr/local").gsub("$_localbase", "/usr/local").split
    end

    private def self.resolve(file : String, root : String, service : String?) : String
      if service
        check_service(service)
        path_in(root, File.join("/etc", CONF_D, service))
      else
        path_in(root, file)
      end
    end

    # *path* below *root* (an absolute path stays under it).
    private def self.path_in(root : String, path : String) : String
      root == "/" ? path : File.join(root, path)
    end

    private def self.check_name(name : String) : Nil
      raise InvalidNameError.new("invalid rc.conf variable name: #{name.inspect}") unless NAME_RE.matches?(name)
    end

    # :nodoc:
    def self.check_service(service : String) : Nil
      if service.empty? || service.includes?('/') || service.includes?('\0') || service.starts_with?('.') || service.each_char.any?(&.whitespace?)
        raise InvalidNameError.new("invalid service name: #{service.inspect}")
      end
    end
  end
end
