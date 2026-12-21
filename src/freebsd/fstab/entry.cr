module FreeBSD::Fstab
  # The `fs_type` of an entry (fstab(5)): the first of these found in its
  # options.
  enum Kind
    # Mounted read-write.
    RW
    # Read-write with quotas.
    RQ
    # Mounted read-only.
    RO
    # Swap space (`swapon(8)`).
    SW
    # Ignored: shows an unused partition.
    XX

    # The keyword as written in the options (`"rw"`, …).
    def keyword : String
      to_s.downcase
    end

    # The kind named by an option, if it is one.
    def self.from_option?(option : String) : Kind?
      case option
      when "rw" then RW
      when "rq" then RQ
      when "ro" then RO
      when "sw" then SW
      when "xx" then XX
      end
    end
  end

  # One line of fstab(5): `struct fstab` of getfsent(3). The fields can be
  # changed; `Table` writes a changed entry in its own format and keeps
  # the original text of the others.
  class Entry
    # The device, remote file system or other source (`fs_spec`).
    property spec : String
    # The mount point (`fs_file`); `"none"` for swap.
    property file : String
    # The file system type (`fs_vfstype`): `"ufs"`, `"zfs"`, `"nfs"`, `"swap"`, …
    property vfstype : String
    # The comma separated mount options, as a list (`fs_mntops`).
    property options : Array(String)
    # Days between dumps (`fs_freq`).
    property freq : Int32
    # The fsck(8) pass number (`fs_passno`).
    property passno : Int32

    # Set by `Table` while the entry is unchanged since it was parsed.
    @original_text : String?
    @original : Tuple(String, String, String, Array(String), Int32, Int32)?

    def initialize(@spec : String, @file : String, @vfstype : String,
                   options : String | Array(String) = "rw", @freq : Int32 = 0, @passno : Int32 = 0)
      @options = options.is_a?(String) ? Entry.split_options(options) : options.dup
    end

    # :nodoc:
    def self.split_options(text : String) : Array(String)
      text.split(',').reject(&.empty?)
    end

    # :nodoc:
    # Marks the entry as read from *text*, to write that back while it is
    # unchanged.
    def remember(text : String) : self
      @original_text = text
      @original = snapshot
      self
    end

    private def snapshot
      {@spec, @file, @vfstype, @options.dup, @freq, @passno}
    end

    # True when changed since it was parsed (always for a new entry).
    def modified? : Bool
      @original != snapshot
    end

    # The first of `rw`, `rq`, `ro`, `sw`, `xx` in the options
    # (`fs_type`), nil when there is none.
    def kind : Kind?
      options.each do |option|
        if kind = Kind.from_option?(option)
          return kind
        end
      end
    end

    # The options as written in the file (`fs_mntops`).
    def mntops : String
      options.join(',')
    end

    # Whether the option *name* is present, with or without a value
    # (`noauto`, `size=1g`).
    def option?(name : String) : Bool
      options.any? { |option| option == name || option.starts_with?("#{name}=") }
    end

    # The value of `name=value`, or nil.
    def option(name : String) : String?
      prefix = "#{name}="
      options.each { |option| return option[prefix.size..] if option.starts_with?(prefix) }
    end

    # Adds *name* (or `name=value`) unless it is present; with a value an
    # existing `name=…` is replaced.
    def set_option(name : String, value : String? = nil) : self
      text = value ? "#{name}=#{value}" : name
      Entry.check_option!(text)
      if index = options.index { |option| option == name || option.starts_with?("#{name}=") }
        options[index] = text
      else
        options << text
      end
      self
    end

    # Removes *name* and `name=…`.
    def delete_option(name : String) : self
      options.reject! { |option| option == name || option.starts_with?("#{name}=") }
      self
    end

    def swap? : Bool
      kind.try(&.sw?) || vfstype == "swap"
    end

    def read_only? : Bool
      kind.try(&.ro?) || false
    end

    # Not mounted at boot (`noauto`).
    def noauto? : Bool
      option?("noauto")
    end

    # Mounted late in startup (`late`).
    def late? : Bool
      option?("late")
    end

    # A file system `mount -a` would mount: not `xx`, not swap, not
    # `noauto`.
    def mountable? : Bool
      !swap? && kind != Kind::XX && !noauto?
    end

    # True for a network file system (`nfs`, `smbfs`, a `host:/path` spec).
    def network? : Bool
      {"nfs", "smbfs", "nfs4"}.includes?(vfstype) || (spec.includes?(':') && !spec.starts_with?('/'))
    end

    # :nodoc:
    def self.bad_char?(char : Char, extra : Char) : Bool
      char.ascii_whitespace? || char == '#' || char == extra || char.ord < 0x20 || char.ord == 0x7f
    end

    # :nodoc:
    # Raises `ArgumentError` for an option that would break the line: blank
    # or `#` (field split, comment) or `,` (a second option). Control bytes
    # and NUL are refused too.
    def self.check_option!(option : String) : String
      if option.empty? || option.each_char.any? { |char| Entry.bad_char?(char, ',') }
        raise ArgumentError.new("invalid fstab option #{option.inspect} (empty, or blank, '#', ',' or a control character)")
      end
      option
    end

    # Raises `ArgumentError` when the entry cannot be written as one line
    # that reads back the same: `vfstype` and every option must be a single
    # word without blanks, `#` (and, for options, `,`), control bytes or NUL;
    # `spec` and `file` must not be empty (they are vis(3) encoded). `to_s`
    # (so every write of a changed entry) calls this: a hostile name cannot
    # inject a line or a field.
    def validate! : self
      raise ArgumentError.new("fstab spec is empty") if spec.empty?
      raise ArgumentError.new("fstab file is empty") if file.empty?
      if vfstype.empty? || vfstype.each_char.any? { |char| Entry.bad_char?(char, ',') }
        raise ArgumentError.new("invalid fstab vfstype #{vfstype.inspect}")
      end
      raise ArgumentError.new("fstab entry has no options") if options.empty?
      options.each { |option| Entry.check_option!(option) }
      self
    end

    # The fstab line: tab separated, spec and file vis(3) encoded. Raises
    # `ArgumentError` for an entry `validate!` refuses.
    def to_s(io : IO) : Nil
      validate!
      io << Vis.encode(spec) << '\t' << Vis.encode(file) << '\t' << vfstype << '\t'
      io << mntops << '\t' << freq << '\t' << passno
    end

    # The text to write: the original line while unchanged, else `to_s`.
    def to_line : String
      if text = @original_text
        return text unless modified?
      end
      to_s
    end

    def ==(other : Entry) : Bool
      spec == other.spec && file == other.file && vfstype == other.vfstype &&
        options == other.options && freq == other.freq && passno == other.passno
    end

    # Parses one line; nil for a comment or blank line. Raises
    # `ArgumentError` (the reason) for a line getfsent(3) rejects.
    def self.parse(line : String) : Entry?
      stripped = line.strip
      return if stripped.empty? || stripped.starts_with?('#')
      fields = [] of String
      stripped.split(/[ \t]+/) do |field|
        break if field.starts_with?('#')
        fields << field
      end
      raise ArgumentError.new("fewer than four fields") if fields.size < 4
      freq = parse_number(fields[4]?)
      passno = parse_number(fields[5]?)
      entry = new(Vis.decode(fields[0]), Vis.decode(fields[1]), fields[2], fields[3], freq, passno)
      raise ArgumentError.new("no rw, ro, rq, sw or xx in the options") unless entry.kind
      entry.remember(line)
    end

    # Like atoi(3), which getfsent(3) uses: leading digits, else 0.
    private def self.parse_number(field : String?) : Int32
      return 0 unless field
      digits = field.lstrip('-').each_char.take_while(&.ascii_number?).join
      value = digits.to_i32? || 0
      field.starts_with?('-') ? -value : value
    end
  end
end
