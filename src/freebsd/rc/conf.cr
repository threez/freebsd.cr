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
  # With a `root:` other than `/` the files are reached with `openat(2)` below
  # the root (`SafeFS`): `..` in *file* is refused, and a symlink anywhere
  # below the root (also the file itself) raises `SafeFS::SymlinkError`
  # instead of being followed, so a guest that owns the tree cannot point the
  # edit at a host file. On the host (`root: "/"`) *file* is used as given
  # (`..` still refused) and a symlinked last component (`/etc/rc.conf` ->
  # elsewhere) is resolved once; reads stop at `MAX_FILE` bytes.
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

    # Largest rc.conf style file that is read (bytes).
    MAX_FILE = 4 * 1024 * 1024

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

    # The directories an rc.conf edit may reach, as open descriptors instead
    # of a root path: `etc` is the target's `/etc` and `local_etc` its
    # `/usr/local/etc`. Pass it as `root:` and every file is looked up below
    # one of the two with `openat(2)` (`SafeFS`), never by path, so a process
    # in Capsicum capability mode can use it, and nothing outside the two
    # directories is reachable (a file elsewhere reads as missing, writing it
    # raises `InvalidNameError`). Symlinks are never followed, as with a
    # non-host root. The descriptors are not closed.
    #
    # ```
    # roots = FreeBSD::RC::Conf::Roots.new(etc_fd, local_etc_fd)
    # FreeBSD::RC::Conf.set("sshd_enable", "YES", root: roots)
    # ```
    struct Roots
      getter etc : Int32
      getter local_etc : Int32?

      def initialize(@etc : Int32, @local_etc : Int32? = nil)
      end

      # The descriptor and the path below it for the absolute *file*, nil
      # when it is in neither directory.
      def locate(file : String) : {Int32, String}?
        parts = SafeFS.components(file)
        if parts.size > 1 && parts[0] == "etc"
          {@etc, parts[1..].join('/')}
        elsif parts.size > 3 && parts[0, 3] == ["usr", "local", "etc"] && (local = @local_etc)
          {local, parts[3..].join('/')}
        end
      end
    end

    NAME_RE = /\A[A-Za-z_][A-Za-z0-9_]*\z/
    LINE_RE = /\A[ \t]*(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)(\+?)=/

    # The value of *name* in rc.conf file *file* (under *root*) alone:
    # nil when unset or the file is missing. Use `lookup` for the value
    # rc.subr would see.
    def self.get(name : String, file : String = DEFAULT_FILE, root : String | Roots = "/") : String?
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
    def self.set(name : String, value : String, file : String = DEFAULT_FILE, root : String | Roots = "/", service : String? = nil) : Bool
      check_name(name)
      raise InvalidNameError.new("rc.conf value for #{name} contains a NUL byte") if value.includes?('\0')
      path = resolve(file, root, service)
      text = read_text(path, root) || ""
      assignments = parse(text).select { |item| item.name == name }
      line = "#{name}=#{quote(value)}\n"

      if assignments.empty?
        text += "\n" unless text.empty? || text.ends_with?('\n')
        updated = text + line
      else
        return false if effective(assignments) == value
        updated = splice(text, assignments, line)
      end
      write(path, root, updated)
    end

    # Removes every assignment of *name* from *file*. Returns true when
    # something was removed.
    def self.delete(name : String, file : String = DEFAULT_FILE, root : String | Roots = "/", service : String? = nil) : Bool
      check_name(name)
      path = resolve(file, root, service)
      text = read_text(path, root) || (return false)
      assignments = parse(text).select { |item| item.name == name }
      return false if assignments.empty?
      write(path, root, splice(text, assignments, ""))
    end

    # The effective variables of one file.
    def self.read(file : String = DEFAULT_FILE, root : String | Roots = "/") : Hash(String, String)
      text = read_text(file, root) || (return {} of String => String)
      apply(parse(text), {} of String => String)
    end

    # All variables the way rc.subr sees them for *service*: the defaults
    # (`/etc/defaults/rc.conf`), the files in `rc_conf_files`
    # (`/etc/rc.conf`, `/etc/rc.conf.local`) and, with *service*,
    # `rc.conf.d/<service>` in `/etc` and the `local_startup` directories
    # (a file, or a directory of files).
    def self.load(root : String | Roots = "/", service : String? = nil) : Hash(String, String)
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
          base = File.join(dir, CONF_D, service)
          case entry_kind(base, root)
          when :file then apply_file(vars, base, root)
          when :dir  then children(base, root).sort!.each { |entry| apply_file(vars, File.join(base, entry), root) }
          end
        end
      end
      vars
    end

    # The effective value of *name* (see `load`).
    def self.lookup(name : String, root : String | Roots = "/", service : String? = nil) : String?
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
    def self.enabled?(service : String, root : String | Roots = "/", rcvar : String? = nil) : Bool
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

    private def self.apply_file(vars : Hash(String, String), file : String, root : String | Roots) : Nil
      text = read_text(file, root)
      apply(parse(text), vars) if text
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

    private def self.write(file : String, root : String | Roots, content : String) : Bool
      check_file!(file)
      if root.is_a?(Roots)
        write_at(file, root, content)
      elsif root == "/"
        AtomicFile.write_if_changed(file, content, follow_symlinks: true, create_parents: true)
      else
        AtomicFile.write_if_changed(file, content, root: root, create_parents: true)
      end
    end

    # `AtomicFile.write_if_changed` through the directory descriptors of
    # *roots* (same guarantees: exclusive temporary file, fchmod/fchown through
    # the descriptor, fsync, rename; an existing file keeps its mode and owner).
    private def self.write_at(file : String, roots : Roots, content : String) : Bool
      dir_fd, relative = roots.locate(file) || raise InvalidNameError.new("rc.conf file #{file.inspect} is not below /etc or /usr/local/etc")
      SafeFS.with_parent_at(dir_fd, relative, create: true) do |dir, name|
        existing = SafeFS.lstat(dir, name)
        if existing
          raise SafeFS::SymlinkError.new("#{file.inspect} is a symlink") if SafeFS.symlink?(existing)
          raise SafeFS::NotRegularError.new("#{file.inspect} is not a regular file") unless SafeFS.regular?(existing)
          if existing.st_size == content.bytesize
            next false if SafeFS.read_file_at(dir_fd, relative, max: content.bytesize + 1) == content
          end
        end
        mode = existing ? (existing.st_mode & 0o7777).to_i32 : 0o644
        owner = existing ? {existing.st_uid.to_i, existing.st_gid.to_i} : nil
        SafeFS.replace_file(dir, name, content.to_slice, mode: mode, owner: owner)
        true
      end
    end

    # *file* must be a usable path: no NUL byte, no `..` component.
    # :nodoc:
    def self.check_file!(file : String) : Nil
      SafeFS.check_string!(file, "file")
      raise InvalidNameError.new("rc.conf file #{file.inspect} contains '..'") if file.split('/').includes?("..")
    rescue ex : SafeFS::PathError
      raise InvalidNameError.new("invalid rc.conf file: #{ex.message}")
    end

    # The text of *file* below *root* (see the module comment), nil when it
    # is missing or not a regular file; `SafeFS::SymlinkError` for a symlink
    # below a non-host root, `SafeFS::TooLargeError` above *max* bytes.
    # :nodoc:
    def self.read_text(file : String, root : String | Roots = "/", max : Int = MAX_FILE) : String?
      check_file!(file)
      if root.is_a?(Roots)
        located = root.locate(file) || return
        SafeFS.read_file_at(located[0], located[1], max: max)
      elsif root == "/"
        SafeFS.read_file(nil, host_file(file), max: max)
      else
        SafeFS.read_file(root, file, max: max)
      end
    rescue SafeFS::NotRegularError | File::NotFoundError
      nil
    rescue ex : SafeFS::Error
      raise ex unless missing?(ex)
      nil
    end

    # `:file`, `:dir` or nil for *file* below *root* (a symlink counts as a
    # file below a non-host root, so that reading it fails closed).
    # :nodoc:
    def self.entry_kind(file : String, root : String | Roots = "/") : Symbol?
      check_file!(file)
      if root == "/"
        info = File.info?(file)
        return unless info
        return info.directory? ? :dir : (info.file? ? :file : nil)
      end
      if root.is_a?(Roots)
        located = root.locate(file) || return
        return SafeFS.with_parent_at(located[0], located[1]) { |dir, name| kind_of(dir, name) }
      end
      SafeFS.with_parent(root, file) { |dir, name| kind_of(dir, name) }
    rescue ex : SafeFS::Error
      raise ex unless missing?(ex)
      nil
    end

    private def self.kind_of(dir : Int32, name : String) : Symbol?
      stat = SafeFS.lstat(dir, name)
      return unless stat
      if SafeFS.directory?(stat)
        :dir
      elsif SafeFS.regular?(stat) || SafeFS.symlink?(stat)
        :file
      end
    end

    # The entry names of directory *file* below *root*.
    # :nodoc:
    def self.children(file : String, root : String | Roots = "/") : Array(String)
      check_file!(file)
      return Dir.children(file) if root == "/"
      if root.is_a?(Roots)
        located = root.locate(file) || return [] of String
        return SafeFS.list_at(located[0], located[1])
      end
      root_fd = SafeFS.open_dir(root)
      begin
        fd = SafeFS.walk(root_fd, SafeFS.components(file))
      ensure
        LibC.close(root_fd)
      end
      handle = SafeFS::LibSafeFS.fdopendir(fd)
      if handle.null?
        LibC.close(fd)
        return [] of String
      end
      names = [] of String
      begin
        while entry = LibC.readdir(handle)
          name = String.new(entry.value.d_name.to_unsafe)
          names << name unless name == "." || name == ".."
        end
      ensure
        LibC.closedir(handle)
      end
      names
    end

    private def self.missing?(ex : SafeFS::Error) : Bool
      !!ex.errno.try { |errno| errno.enoent? || errno.enotdir? }
    end

    # A symlinked last component of a host file is resolved once (the host
    # directory is trusted); a dangling link reads as missing.
    private def self.host_file(path : String) : String
      info = File.info?(path, follow_symlinks: false)
      info && info.symlink? ? File.realpath(path) : path
    end

    # The `local_startup` directories (`${_localbase}` is /usr/local).
    # :nodoc:
    def self.local_dirs(vars : Hash(String, String)) : Array(String)
      raw = vars["local_startup"]? || DEFAULT_LOCALDIR
      raw.gsub("${_localbase}", "/usr/local").gsub("$_localbase", "/usr/local").split
    end

    private def self.resolve(file : String, root : String | Roots, service : String?) : String
      if service
        check_service(service)
        File.join("/etc", CONF_D, service)
      else
        check_file!(file)
        file
      end
    end

    private def self.check_name(name : String) : Nil
      raise InvalidNameError.new("invalid rc.conf variable name: #{name.inspect}") unless NAME_RE.matches?(name)
    end

    # :nodoc:
    def self.check_service(service : String) : Nil
      # A service name becomes a file name below rc.conf.d and part of a
      # variable name: letters, digits and `_ . + -` only, no leading dot.
      unless service.matches?(/\A[A-Za-z0-9_+-][A-Za-z0-9_.+-]*\z/)
        raise InvalidNameError.new("invalid service name: #{service.inspect}")
      end
    end
  end
end
