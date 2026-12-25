module FreeBSD::PF
  # The text of a pf.conf(5) file, understood just well enough to make it
  # call an anchor: rules loaded with `PF.load(anchor: "myapp")` are only
  # evaluated when the main rule set calls the anchor, and the main rule set
  # is the operator's file.
  #
  # The file is split into statements (comments, quotes, `\` line ends and
  # `{ … }` blocks are respected) and lines are only ever added, in the place
  # pf.conf's order allows: a translation anchor after the last translation
  # rule (the first match wins there, so the operator's rules keep
  # precedence), the filter anchor at the end. Nothing else in the file changes.
  #
  # ```
  # FreeBSD::PF::Conf.ensure_anchor("myapp") # => true (lines added, rules loaded)
  # FreeBSD::PF::Conf.ensure_anchor("myapp") # => false (it was there)
  #
  # conf = FreeBSD::PF::Conf.new(File.read("/etc/pf.conf"))
  # conf.missing("myapp")          # => [Nat, Rdr]
  # conf.with_anchor("myapp").text # the new text, nothing written
  # ```
  class Conf
    PATH  = "/etc/pf.conf"
    PFCTL = "/sbin/pfctl"

    # The groups of statements pfctl wants in this order.
    enum Section
      Options
      Ether
      Normalization
      Queueing
      Translation
      Filter
    end

    # The statements that call an anchor.
    enum Call
      Nat
      Rdr
      Binat
      Filter
      Ether

      # The statement's words, as in pf.conf.
      def keyword : String
        case self
        in .nat?    then "nat-anchor"
        in .rdr?    then "rdr-anchor"
        in .binat?  then "binat-anchor"
        in .filter? then "anchor"
        in .ether?  then "ether anchor"
        end
      end

      def section : Section
        case self
        in .nat?, .rdr?, .binat? then Section::Translation
        in .filter?              then Section::Filter
        in .ether?               then Section::Ether
        end
      end
    end

    # What `ensure_anchor` adds unless told otherwise.
    DEFAULT_CALLS = [Call::Nat, Call::Rdr, Call::Binat, Call::Filter]

    SECTIONS = {
      "set" => Section::Options, "ether" => Section::Ether, "scrub" => Section::Normalization,
      "altq" => Section::Queueing, "queue" => Section::Queueing,
      "nat" => Section::Translation, "rdr" => Section::Translation, "binat" => Section::Translation,
      "nat-anchor" => Section::Translation, "rdr-anchor" => Section::Translation, "binat-anchor" => Section::Translation,
      "pass" => Section::Filter, "block" => Section::Filter, "match" => Section::Filter,
      "anchor" => Section::Filter, "antispoof" => Section::Filter,
    }

    # One statement: its first words (unquoted), where its first line begins
    # and where the line after it begins (byte offsets), and its section (nil
    # for macros, tables, `load` and `include`, which may stand anywhere).
    record Statement, words : Array(String), start : Int32, finish : Int32 do
      def section : Section?
        first = words[0]? || return
        return if words[1]? == "=" # a macro may have any name
        first = words[1]? || first if first == "no"
        SECTIONS[first]?
      end

      def include? : Bool
        words[0]? == "include" && words[1]? != "="
      end

      # The anchor this statement calls with *call*, if it does.
      def called(call : Call) : String?
        keywords = call.keyword.split(' ')
        words[keywords.size]? if words[0, keywords.size] == keywords
      end
    end

    # Words kept per statement: enough for `ether anchor "name"`.
    private WORDS = 4

    getter text : String
    getter statements : Array(Statement)

    # Raises `InvalidError` for text with an open quote or block.
    def initialize(@text : String)
      @statements = Scanner.new(@text).statements
    end

    # The calls among *calls* that the file does not make for *anchor*. A
    # wildcard counts for the anchors directly below it (`"jails/*"` calls
    # `jails/web`, `"*"` calls `web`), as in the kernel. A name written with a macro
    # and calls in an included file are not seen.
    def missing(anchor : String, calls : Array(Call) = DEFAULT_CALLS) : Array(Call)
      Conf.check_name!(anchor)
      parent, slash, _ = anchor.rpartition('/')
      names = {anchor, slash.empty? ? "*" : "#{parent}/*"}
      calls.reject do |call|
        @statements.any? { |statement| statement.called(call).try { |name| names.includes?(name.lchop('/')) } }
      end
    end

    # The file with the missing calls of *anchor* added; `self` when there are none.
    def with_anchor(anchor : String, calls : Array(Call) = DEFAULT_CALLS) : Conf
      missing(anchor, calls).reduce(self) do |conf, call|
        Conf.new(conf.insert("#{call.keyword} \"#{anchor}\"\n", call.section))
      end
    end

    protected def insert(line : String, section : Section) : String
      offset = insertion_point(section)
      before = @text.byte_slice(0, offset)
      before += "\n" unless before.empty? || before.ends_with?('\n')
      before + line + @text.byte_slice(offset)
    end

    private def insertion_point(section : Section) : Int32
      return @text.bytesize if section.filter?
      if last = @statements.reverse_each.find { |statement| statement.section.try(&.<=(section)) }
        return last.finish
      end
      # Nothing before it: ahead of the first later rule. What an include holds is not
      # known, so it counts as one (`check!` has the last word).
      later = @statements.find { |statement| statement.include? || statement.section }
      later ? later.start : @text.bytesize
    end

    # :nodoc:
    def self.check_name!(anchor : String) : Nil
      PF.check_anchor!(anchor)
      if anchor.each_char.any? { |char| char.ascii_control? || char.in?('"', '\\', '$') }
        raise InvalidError.new("anchor", "anchor #{anchor.inspect} cannot be written to pf.conf")
      end
    end

    # Has pfctl(8) parse *text* without loading it (`pfctl -n`). Raises
    # `InvalidError` with pfctl's messages when it is not a valid pf.conf. Needs root.
    def self.check!(text : String) : Nil
      pfctl(["-n", "-f", "-"], text)
    end

    # Makes the pf.conf at *path* call *anchor* and loads it (`pfctl -f`).
    # True when something was added, false when every call was there (then the file is
    # neither written nor loaded).
    #
    # The new text is checked with `check!` before the file is replaced (atomically, keeping mode
    # and owner), and the old text is put back when it cannot be loaded. *load* false only edits the
    # file. Raises `NotFoundError` without a file; a symlink is refused (`SafeFS::Error`).
    def self.ensure_anchor(anchor : String, calls : Array(Call) = DEFAULT_CALLS, *, path : String = PATH, load : Bool = true) : Bool
      stat = File.info?(path, follow_symlinks: false) || raise NotFoundError.new("pf.conf", "no file #{path}", Errno::ENOENT)
      old = SafeFS.read_file(nil, path) || raise NotFoundError.new("pf.conf", "no file #{path}", Errno::ENOENT)
      wanted = new(old).with_anchor(anchor, calls).text
      return false if wanted == old
      check!(wanted)
      mode = stat.permissions.value.to_i32
      owner = {stat.owner_id.to_i, stat.group_id.to_i}
      SafeFS.write_file(nil, path, wanted, mode: mode, owner: owner)
      begin
        self.load(path) if load
      rescue ex
        SafeFS.write_file(nil, path, old, mode: mode, owner: owner)
        raise ex
      end
      true
    end

    # Loads the file as the main rule set (`pfctl -f`).
    def self.load(path : String = PATH) : Nil
      pfctl(["-f", path])
    end

    private def self.pfctl(args : Array(String), input : String? = nil) : Nil
      output = IO::Memory.new
      status = ::Process.run(PFCTL, args, clear_env: true, output: output, error: output,
        input: input ? IO::Memory.new(input) : ::Process::Redirect::Close)
      raise InvalidError.new("pfctl", "pfctl #{args.join(' ')}: #{output.to_s.strip}") unless status.success?
    rescue ex : ::File::Error
      raise SystemError.new("pfctl", "cannot run #{PFCTL}: #{ex.message}")
    end

    # Splits a file into statements the way pfctl's lexer reads it: `#` comments
    # to the end of the line, a backslash before the line end joins lines (in
    # comments too), and a line end inside `{ … }` does not end the statement.
    private class Scanner
      getter statements = [] of Statement

      @position = 0
      @line = 0
      @start : Int32? = nil
      @words = [] of String
      @depth = 0

      def initialize(text : String)
        @bytes = text.to_slice
        while @position < @bytes.size
          step
        end
        raise InvalidError.new("pf.conf", "a { block is not closed") if @depth > 0
        finish
      end

      private def step : Nil
        case char = @bytes[@position].unsafe_chr
        when '\n'
          @position += 1
          finish if @depth == 0
          @line = @position
        when ' ', '\t', '\r', ','
          @position += 1
        when '\\' then @position += continuation? ? 2 : 1
        when '#'  then skip_comment
        when '{', '}'
          @depth = {@depth + (char == '{' ? 1 : -1), 0}.max
          symbol(char)
        when '='       then symbol(char)
        when '"', '\'' then quoted
        else                bare
        end
      end

      private def continuation? : Bool
        @bytes[@position + 1]? === '\n'.ord
      end

      private def skip_comment : Nil
        while @position < @bytes.size && @bytes[@position] != '\n'.ord
          @position += @bytes[@position] == '\\'.ord && continuation? ? 2 : 1
        end
      end

      private def quoted : Nil
        first = @position + 1
        last = @bytes.index(@bytes[@position], first) || raise InvalidError.new("pf.conf", "a quote is not closed")
        add(String.new(@bytes[first...last]))
        @position = last + 1
      end

      private def symbol(char : Char) : Nil
        add(char.to_s)
        @position += 1
      end

      private def bare : Nil
        first = @position
        while (byte = @bytes[@position]?) && !byte.unsafe_chr.in?('\n', ' ', '\t', '\r', ',', '\\', '#', '{', '}', '=', '"')
          @position += 1
        end
        add(String.new(@bytes[first...@position]))
      end

      private def add(word : String) : Nil
        @start ||= @line
        @words << word if @words.size < WORDS
      end

      private def finish : Nil
        if start = @start
          @statements << Statement.new(@words, start, @position)
        end
        @start = nil
        @words = [] of String
      end
    end
  end
end
