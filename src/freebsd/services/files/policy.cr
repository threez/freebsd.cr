require "./api"

module FreeBSD::Services::Files
  # One kind of file the service may install: the paths (relative to the jail
  # root), the modes and owners it may have, how large it may be and whether
  # missing parent directories are made.
  record Rule, path : Regex, modes : Array(Int32), owners : Array({Int32, Int32}), max_size : Int32,
    create_parents : Bool = false

  # What the service may do: below which directories a jail root may lie and
  # which files may be installed in it. Pure checks, no I/O. The default
  # `Policy.new` has no root prefix and denies everything.
  class Policy
    getter root_prefixes : Array(String)
    getter rules : Array(Rule)

    PATH_CHARS = /\A[A-Za-z0-9._+@=,:-]+\z/
    MAX_PATH   = 1024
    # Bits no installed file may carry: setuid, setgid, sticky.
    SPECIAL_BITS = 0o7000

    # *root_prefixes*: absolute directories a jail root must lie strictly
    # below (`"/jails"` allows `/jails/web`). *rules*: the files that may be
    # installed.
    def initialize(@root_prefixes : Array(String) = [] of String, @rules : Array(Rule) = [] of Rule)
      @root_prefixes.each do |prefix|
        raise ArgumentError.new("root prefix #{prefix.inspect} is not a clean absolute path") unless Policy.clean?(prefix) && prefix != "/"
      end
      @rules.each do |rule|
        raise ArgumentError.new("a rule needs at least one mode") if rule.modes.empty?
        raise ArgumentError.new("a rule needs at least one owner") if rule.owners.empty?
        raise ArgumentError.new("invalid max_size #{rule.max_size}") unless 0 <= rule.max_size <= (1 << 20)
        rule.modes.each do |mode|
          raise ArgumentError.new("invalid mode #{mode.to_s(8)}") unless 0 <= mode <= 0o777
        end
        rule.owners.each do |uid, gid|
          raise ArgumentError.new("invalid owner #{uid}:#{gid}") unless uid >= 0 && gid >= 0
        end
      end
    end

    def configured? : Bool
      !@root_prefixes.empty? && !@rules.empty?
    end

    # *value* is an absolute path made of plain components: no `.`, `..`,
    # empty component, trailing slash, control or unusual character.
    def self.clean?(value : String) : Bool
      return false if value.bytesize > MAX_PATH || !value.starts_with?('/')
      return true if value == "/"
      value[1..].split('/', remove_empty: false).all? { |part| !part.empty? && part != "." && part != ".." && PATH_CHARS.matches?(part) }
    end

    # *path* is relative and made of plain components.
    def self.relative?(value : String) : Bool
      return false if value.empty? || value.bytesize > MAX_PATH || value.starts_with?('/')
      value.split('/', remove_empty: false).all? { |part| !part.empty? && part != "." && part != ".." && PATH_CHARS.matches?(part) }
    end

    # *path* as a jail root: clean and strictly below a root prefix.
    def root!(path : String) : String
      raise Api::Denied.new(reason: "unconfigured") unless configured?
      raise Api::Invalid.new(reason: "root") unless Policy.clean?(path) && @root_prefixes.any? { |prefix| path.starts_with?("#{prefix}/") }
      path
    end

    # *path* as a file inside the jail: relative and plain.
    def path!(path : String) : String
      raise Api::Denied.new(reason: "unconfigured") unless configured?
      raise Api::Invalid.new(reason: "path") unless Policy.relative?(path)
      path
    end

    # The rule that allows *path*, `Denied("path")` when there is none.
    def rule!(path : String) : Rule
      @rules.find { |rule| whole?(rule.path, path) } || raise Api::Denied.new(reason: "path")
    end

    # The rule for *path*, with *size*, *mode*, *uid* and *gid* checked
    # against it.
    def check!(path : String, size : Int, mode : Int, uid : Int, gid : Int) : Rule
      rule = rule!(path!(path))
      raise Api::Invalid.new(reason: "mode") if mode < 0 || mode & SPECIAL_BITS != 0 || mode > 0o777
      raise Api::Denied.new(reason: "mode") unless rule.modes.includes?(mode)
      raise Api::Denied.new(reason: "owner") unless rule.owners.includes?({uid.to_i32, gid.to_i32})
      raise Api::LimitExceeded.new(limit: "size") if size > rule.max_size
      rule
    end

    private def whole?(pattern : Regex, text : String) : Bool
      match = pattern.match(text)
      !match.nil? && match.begin == 0 && match.end == text.size
    end
  end
end
