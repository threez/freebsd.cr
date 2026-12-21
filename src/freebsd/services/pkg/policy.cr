require "./api"

module FreeBSD::Services::Pkg
  # Where the service operates: this jail or this chroot (at most one), or the
  # host itself when neither is set. Fixed when the server is built; clients
  # cannot name a path or a jail.
  struct Target
    JAIL = /\A[A-Za-z0-9_][A-Za-z0-9_.\-]*\z/
    getter jail : String?
    getter chroot : String?

    def initialize(@jail : String? = nil, @chroot : String? = nil)
      raise ArgumentError.new("a target is a jail or a chroot, not both") if @jail && @chroot
      if jail = @jail
        raise ArgumentError.new("invalid jail name #{jail.inspect}") unless JAIL.matches?(jail)
      end
      if path = @chroot
        raise ArgumentError.new("invalid chroot path #{path.inspect}") unless Target.clean_path?(path)
      end
    end

    # True for an absolute path without NUL, empty, `.` or `..` components
    # (and not `/` itself).
    def self.clean_path?(path : String) : Bool
      return false if path.size < 2 || path.includes?('\0') || path.ends_with?('/')
      return false unless path.starts_with?('/')
      path.split('/')[1..].none? { |part| part.empty? || part == "." || part == ".." }
    end

    # True when the service has to enter a jail or chroot before it works.
    def set? : Bool
      !@jail.nil? || !@chroot.nil?
    end
  end

  # What the service is allowed to do: the operations, the allowed package
  # names (exact or glob), the allowed repositories, the number of packages
  # per call and the target. Plus the pure validation of the requests. The
  # default `Policy.new` allows nothing.
  class Policy
    enum Op
      Ensure
      Installed
      UpdateCatalog
    end

    ALL_OPERATIONS = Op.values

    MAX_NAME_LENGTH = 200
    # A package name: letters, digits and `. _ + -`, not starting with `-`
    # (it would be an option) or a dot.
    NAME = /\A[A-Za-z0-9_][A-Za-z0-9_.+\-]*\z/
    # A pattern of the allow-list: a name with `*` and `?`.
    PATTERN    = /\A[A-Za-z0-9_*?][A-Za-z0-9_.+\-*?]*\z/
    REPOSITORY = /\A[A-Za-z0-9_][A-Za-z0-9_.\-]*\z/

    getter names : Array(String)
    getter repositories : Array(String)
    getter max_packages : Int32
    getter operations : Set(Op)
    getter target : Target

    # *names* lists exact package names or globs (`*`, `?`); an empty list
    # allows no package. *repositories* are the names of the repositories the
    # service may use. Raises `ArgumentError` for an invalid entry.
    def initialize(names : Enumerable(String) = [] of String, repositories : Enumerable(String) = [] of String,
                   max_packages : Int = 0, operations : Enumerable(Op) = [] of Op, @target : Target = Target.new)
      @names = names.to_a
      @names.each do |pattern|
        raise ArgumentError.new("invalid package pattern #{pattern.inspect}") unless pattern.bytesize <= MAX_NAME_LENGTH && PATTERN.matches?(pattern)
      end
      @repositories = repositories.to_a
      @repositories.each do |repo|
        raise ArgumentError.new("invalid repository name #{repo.inspect}") unless REPOSITORY.matches?(repo)
      end
      raise ArgumentError.new("negative max_packages") if max_packages < 0
      @max_packages = max_packages.to_i32
      @operations = operations.to_set
    end

    # Shell-style match of *text* against *pattern* (`*` any run, `?` one
    # character; nothing else is special).
    def self.glob?(pattern : String, text : String) : Bool
      p = 0
      t = 0
      star = -1
      mark = 0
      while t < text.size
        if p < pattern.size && (pattern[p] == '?' || pattern[p] == text[t])
          p += 1
          t += 1
        elsif p < pattern.size && pattern[p] == '*'
          star = p
          mark = t
          p += 1
        elsif star >= 0
          p = star + 1
          mark += 1
          t = mark
        else
          return false
        end
      end
      while p < pattern.size && pattern[p] == '*'
        p += 1
      end
      p == pattern.size
    end

    # Raises `Denied("unconfigured")` when nothing is configured and
    # `Denied("operation")` unless *op* was enabled.
    def allow!(op : Op) : Nil
      raise Api::Denied.new(reason: "unconfigured") if @names.empty? && @repositories.empty?
      raise Api::Denied.new(reason: "operation") unless @operations.includes?(op)
    end

    # True when *name* is on the allow-list.
    def name_allowed?(name : String) : Bool
      @names.any? { |pattern| Policy.glob?(pattern, name) }
    end

    # Parses the wire list of package names: at most `max_packages`, each a
    # valid name on the allow-list; duplicates dropped, order kept. A
    # `Denied("name")` does not say which name (the client knows what it
    # sent).
    def names!(text : String) : Array(String)
      list = Pkg.unpack(text)
      raise Api::Invalid.new(reason: "no packages") if list.empty?
      raise Api::LimitExceeded.new(limit: "packages") if list.size > @max_packages
      list.each do |name|
        raise Api::Invalid.new(reason: "name") unless name.bytesize <= MAX_NAME_LENGTH && NAME.matches?(name)
      end
      list.each do |name|
        raise Api::Denied.new(reason: "name") unless name_allowed?(name)
      end
      list.uniq
    end

    # Every enabled repository must be allowed: libpkg installs from any
    # enabled repository, so one that is not allowed makes the operation
    # refuse.
    def repositories!(enabled : Enumerable(String)) : Nil
      enabled.each do |repo|
        raise Api::Denied.new(reason: "repository") unless @repositories.includes?(repo)
      end
    end
  end
end
