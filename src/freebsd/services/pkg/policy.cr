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
      Explicit
      Remove
      Autoremove
      InstallUrl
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
    getter unsigned_repositories : Array(String)
    getter url_prefixes : Array(String)
    getter max_url_bytes : Int64

    DEFAULT_MAX_URL_BYTES = 256_i64 * 1024 * 1024
    MAX_URL_LENGTH        = 2048
    # The path of a package URL: plain file-name characters, no `%`
    # escapes, `?`, `#` or `;`.
    URL_PATH = /\A\/[A-Za-z0-9_.+,~@:\/\-]*\z/
    SHA256   = /\A[0-9a-f]{64}\z/

    # *names* lists exact package names or globs (`*`, `?`); an empty list
    # allows no package. *repositories* are the names of the repositories the
    # service may use. Enabled repositories without a signature
    # (`signature_type: none`) are refused unless they are listed in
    # *unsigned_repositories* (a pkgbase mirror, say). *url_prefixes* are the
    # `https://` prefixes `install_url` may fetch from (each ends in `/`);
    # *max_url_bytes* caps such a download. Raises `ArgumentError` for an
    # invalid entry.
    def initialize(names : Enumerable(String) = [] of String, repositories : Enumerable(String) = [] of String,
                   max_packages : Int = 0, operations : Enumerable(Op) = [] of Op, @target : Target = Target.new,
                   unsigned_repositories : Enumerable(String) = [] of String,
                   url_prefixes : Enumerable(String) = [] of String, max_url_bytes : Int = DEFAULT_MAX_URL_BYTES)
      @names = names.to_a
      @names.each do |pattern|
        raise ArgumentError.new("invalid package pattern #{pattern.inspect}") unless pattern.bytesize <= MAX_NAME_LENGTH && PATTERN.matches?(pattern)
      end
      @repositories = repositories.to_a
      @repositories.each do |repo|
        raise ArgumentError.new("invalid repository name #{repo.inspect}") unless REPOSITORY.matches?(repo)
      end
      @unsigned_repositories = unsigned_repositories.to_a
      @unsigned_repositories.each do |repo|
        raise ArgumentError.new("invalid repository name #{repo.inspect}") unless REPOSITORY.matches?(repo)
      end
      @url_prefixes = url_prefixes.to_a
      @url_prefixes.each do |prefix|
        raise ArgumentError.new("invalid URL prefix #{prefix.inspect}") unless Policy.clean_url?(prefix, prefix: true)
      end
      raise ArgumentError.new("max_url_bytes must be positive") unless max_url_bytes > 0
      @max_url_bytes = max_url_bytes.to_i64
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

    # True for an `https://host[:port]/path` URL of plain characters: no
    # user info, query, fragment, escapes or `.`/`..` segments, at most
    # `MAX_URL_LENGTH` bytes. With *prefix* the path must end in `/`.
    def self.clean_url?(url : String, prefix : Bool = false) : Bool
      return false if url.bytesize > MAX_URL_LENGTH || !url.ascii_only? || !url.starts_with?("https://")
      uri = URI.parse(url) rescue (return false)
      return false unless plain_host?(uri)
      path = uri.path
      return false if !URL_PATH.matches?(path) || (prefix && !path.ends_with?('/'))
      path.split('/').none? { |part| part == "." || part == ".." }
    end

    private def self.plain_host?(uri : URI) : Bool
      host = uri.host
      !host.nil? && host.matches?(/\A[A-Za-z0-9.\-]+\z/) && uri.user.nil? && uri.password.nil? && uri.query.nil? && uri.fragment.nil?
    end

    # Checks an `install_url` request: a clean URL below a configured
    # prefix and a lower-case SHA-256. Returns the digest.
    def url!(url : String, sha256 : String) : String
      raise Api::Denied.new(reason: "url") unless Policy.clean_url?(url) && @url_prefixes.any? { |prefix| url.starts_with?(prefix) && url.size > prefix.size }
      digest = sha256.downcase
      raise Api::Denied.new(reason: "sha256") unless SHA256.matches?(digest)
      digest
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

    # Checks the list of package names: at most `max_packages`, each a
    # valid name on the allow-list; duplicates dropped, order kept. A
    # `Denied("name")` does not say which name (the client knows what it
    # sent).
    def names!(list : Array(String)) : Array(String)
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
    # The enabled repositories without a signature (*unsigned*) must be
    # listed in `unsigned_repositories`.
    def signatures!(unsigned : Enumerable(String)) : Nil
      unsigned.each do |repo|
        raise Api::Denied.new(reason: "signature") unless @unsigned_repositories.includes?(repo)
      end
    end

    def repositories!(enabled : Enumerable(String)) : Nil
      enabled.each do |repo|
        raise Api::Denied.new(reason: "repository") unless @repositories.includes?(repo)
      end
    end
  end
end
