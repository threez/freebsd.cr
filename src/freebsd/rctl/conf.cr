module FreeBSD::Rctl
  # Where rc.d/rctl reads its rules (`rctl_rules` in rc.conf).
  CONF_PATH = "/etc/rctl.conf"

  # Parses rctl.conf(5) text the way rc.d/rctl does: one rule per line in
  # rctl(8) syntax (abbreviations, user names and units allowed), only its
  # first word counts, and empty lines and lines starting with `#` are
  # skipped. Raises `ParseError` naming the line of a bad rule.
  #
  # ```
  # FreeBSD::Rctl.parse_conf(<<-CONF)
  #   # web jail
  #   jail:web:memoryuse:deny=512m
  #   user:www:maxproc:deny=100   # per user
  #   CONF
  #
  #
  # # => [jail:web:memoryuse:deny=536870912, user:80:maxproc:deny=100]
  # ```
  def self.parse_conf(text : String, source : String = "rctl.conf") : Array(Rule)
    rules = [] of Rule
    text.each_line.with_index(1) do |line, number|
      word = line.split(limit: 2).first?
      next if word.nil? || word.starts_with?('#')
      begin
        rules << Rule.parse(word)
      rescue ex : ParseError
        raise ParseError.new("#{source}:#{number}: #{ex.message}")
      end
    end
    rules
  end

  # Reads and parses an rctl.conf(5) file without adding anything.
  def self.read_conf(path : String | Path = CONF_PATH) : Array(Rule)
    parse_conf(File.read(path), path.to_s)
  end

  # Adds the rules of an rctl.conf(5) file, like `service rctl start`, and
  # returns them. All or nothing: when the kernel refuses one, the ones
  # already added are removed.
  #
  # With `replace: true` the database ends up holding exactly the file's
  # rules, like `service rctl restart`. The new rules are added first and only
  # then are the rules that are not in the file removed, so no process is ever
  # without its limits in between. If a new rule is refused the ones added are
  # removed again and nothing else was touched. If removing a stale rule fails
  # the others are still removed and the first error is raised (the file's
  # rules are in place by then).
  def self.load_conf(path : String | Path = CONF_PATH, *, replace : Bool = false) : Array(Rule)
    rules = read_conf(path)
    return add(rules) unless replace
    previous = self.rules
    to_add, stale = replace_plan(previous, rules)
    add(to_add)
    failures = [] of Exception
    stale.each do |rule|
      remove(rule)
    rescue ex
      failures << ex
    end
    failures.first?.try { |ex| raise ex }
    rules
  end

  # What `load_conf(replace: true)` does: the rules of the file that are not
  # in the database yet, and the database rules that are not in the file.
  # :nodoc:
  def self.replace_plan(previous : Array(Rule), wanted : Array(Rule)) : {Array(Rule), Array(Rule)}
    have = previous.map(&.to_s).to_set
    want = wanted.map(&.to_s).to_set
    {wanted.reject { |rule| have.includes?(rule.to_s) }, previous.reject { |rule| want.includes?(rule.to_s) }}
  end

  # Removes every rule, like `service rctl stop` (`rctl -r :`).
  def self.clear : Nil
    remove(ALL)
  end

  # rctl.conf(5) text for `rules` (default: every rule in the database), to
  # write to /etc/rctl.conf so they are set again at boot.
  #
  # ```
  # File.write(FreeBSD::Rctl::CONF_PATH, FreeBSD::Rctl.to_conf)
  # ```
  def self.to_conf(rules : Enumerable(Rule) = self.rules) : String
    String.build do |io|
      io << "# rctl.conf(5), written by FreeBSD::Rctl\n"
      rules.each { |rule| io << rule << '\n' }
    end
  end
end
