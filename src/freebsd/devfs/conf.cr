module FreeBSD::Devfs
  # The files rc.d/devfs reads, in order (`devfs_rulesets` in rc.conf).
  CONF_PATHS = ["/etc/defaults/devfs.rules", "/etc/devfs.rules"]

  # A named ruleset from a devfs.rules(5) file.
  record Definition, name : String, number : Int32, rules : Array(Rule) do
    def ruleset : Ruleset
      Ruleset.new(number)
    end
  end

  # Parses devfs.rules(5): `[name=number]` starts a ruleset, the lines
  # after it are devfs(8) `add` commands, `#` starts a comment line, and
  # `$name` refers to a ruleset defined earlier (in this or a previous
  # file, via `names`).
  #
  # ```
  # FreeBSD::Devfs.parse_conf(<<-RULES)
  #   [web_jail=100]
  #   add include $devfsrules_jail
  #   add path 'bpf*' unhide
  #   RULES
  # ```
  def self.parse_conf(text : String, names : Hash(String, Int32) = {} of String => Int32,
                      source : String = "devfs.rules") : Array(Definition)
    definitions = [] of Definition
    current = nil
    text.each_line.with_index(1) do |raw, number|
      line = raw.strip
      next if line.empty? || line.starts_with?('#')
      begin
        if match = line.match(/\A\[\s*([A-Za-z0-9_]+)\s*=\s*(\d+)\s*\]\z/)
          current = Definition.new(match[1], match[2].to_i, [] of Rule)
          names[current.name] = current.number
          definitions << current
        elsif current.nil?
          raise ParseError.new("rule outside a [name=number] section")
        elsif !line.starts_with?("add ") && line != "add"
          raise ParseError.new("only `add` lines are supported: #{line.inspect}")
        else
          current.rules << Rule.parse(line, names)
        end
      rescue ex : ParseError
        raise ParseError.new("#{source}:#{number}: #{ex.message}")
      end
    end
    definitions
  end

  # Reads devfs.rules(5) files (missing ones are skipped), resolving names
  # across them like rc.d/devfs.
  def self.read_conf(paths : Enumerable(String) = CONF_PATHS) : Array(Definition)
    names = {} of String => Int32
    paths.flat_map do |path|
      File.exists?(path) ? parse_conf(File.read(path), names, path) : [] of Definition
    end
  end

  # Loads devfs.rules(5) files into the kernel like rc.d/devfs at boot: each
  # ruleset is replaced by the file's rules. Returns the definitions.
  def self.load_conf(paths : Enumerable(String) = CONF_PATHS) : Array(Definition)
    definitions = read_conf(paths)
    definitions.each { |definition| definition.ruleset.replace(definition.rules) }
    definitions
  end
end
