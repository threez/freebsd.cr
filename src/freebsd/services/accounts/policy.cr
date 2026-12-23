require "./api"

module FreeBSD::Services::Accounts
  # What the service may do: below which directories a jail root may lie, which
  # names, ids, homes, shells, login classes and groups accounts may have, and
  # which ssh keys are accepted. Pure checks, no I/O. The default `Policy.new`
  # has no root prefix and denies everything.
  class Policy
    getter root_prefixes : Array(String)
    getter user_names : Regex
    getter group_names : Regex
    getter uids : Range(Int32, Int32)
    getter gids : Range(Int32, Int32)
    getter homes : Regex
    getter shells : Array(String)
    getter login_classes : Array(String)
    getter member_groups : Array(String)
    getter key_types : Array(String)
    getter max_keys : Int32
    getter max_users : Int32
    getter? require_stopped : Bool
    getter? remove_home : Bool

    PATH_CHARS = /\A[A-Za-z0-9._+@=,:-]+\z/
    MAX_PATH   = 1024
    NEVER      = /(?!)/
    # Ids the service never hands out: 0 is root, 65534 nobody, 65533 nogroup.
    MAX_ID         = 65532
    KEY_LINE       = /\A([a-z0-9@.-]+) ([A-Za-z0-9+\/]+={0,3})(?: ([A-Za-z0-9._@+=:\/ -]{0,64}))?\z/
    MAX_KEYS_BYTES = 16384

    # *root_prefixes*: absolute directories a jail root must lie strictly
    # below. *user_names* and *group_names*: patterns (matched entirely) for
    # names that may be added. *uids* and *gids*: the ids the service owns
    # (within 1..65532); only those accounts and groups are listed, changed
    # or removed. *homes*: pattern for an absolute home, at least two levels
    # deep. *shells* and *login_classes*: allowed values. *member_groups*:
    # groups outside the gid range users may join (never add `wheel` unless
    # the jail manager may make administrators). *key_types*: accepted ssh key
    # types. *max_users*: accounts in the uid range per jail. *require_stopped*:
    # refuse changes of the user and group files while a jail runs at that root
    # (a jail can race the edit); keys are always safe. *remove_home*: allows
    # `delete_user(remove_home: true)`.
    def initialize(@root_prefixes : Array(String) = [] of String, @user_names : Regex = NEVER, @group_names : Regex = NEVER,
                   @uids : Range(Int32, Int32) = 1..0, @gids : Range(Int32, Int32) = 1..0, @homes : Regex = NEVER,
                   @shells : Array(String) = [] of String, @login_classes : Array(String) = [] of String,
                   @member_groups : Array(String) = [] of String, @key_types : Array(String) = ["ssh-ed25519"],
                   @max_keys : Int32 = 16, @max_users : Int32 = 64, @require_stopped : Bool = true, @remove_home : Bool = false)
      @root_prefixes.each do |prefix|
        raise ArgumentError.new("root prefix #{prefix.inspect} is not a clean absolute path") unless Policy.clean?(prefix) && prefix != "/"
      end
      {% for name in %w[uids gids] %}
        range = @{{ name.id }}
        raise ArgumentError.new("{{ name.id }} must lie within 1..#{MAX_ID}") unless range.begin >= 1 && range.end <= MAX_ID && !range.excludes_end?
      {% end %}
      @shells.each { |shell| raise ArgumentError.new("shell #{shell.inspect} is not a clean absolute path") unless Policy.clean?(shell) }
      @login_classes.each { |name| raise ArgumentError.new("invalid login class #{name.inspect}") unless PATH_CHARS.matches?(name) }
      @member_groups.each { |name| raise ArgumentError.new("invalid group #{name.inspect}") unless PATH_CHARS.matches?(name) }
      raise ArgumentError.new("negative max_keys or max_users") if @max_keys < 0 || @max_users < 0
    end

    def configured? : Bool
      !@root_prefixes.empty? && !@uids.none?
    end

    # *value* is an absolute path made of plain components.
    def self.clean?(value : String) : Bool
      return false if value.bytesize > MAX_PATH || !value.starts_with?('/')
      return true if value == "/"
      value[1..].split('/', remove_empty: false).all? { |part| !part.empty? && part != "." && part != ".." && PATH_CHARS.matches?(part) }
    end

    # *path* as a jail root: clean and strictly below a root prefix.
    def root!(path : String) : String
      raise Api::Denied.new(reason: "unconfigured") unless configured?
      raise Api::Invalid.new(reason: "root") unless Policy.clean?(path) && @root_prefixes.any? { |prefix| path.starts_with?("#{prefix}/") }
      path
    end

    def user_name!(name : String) : String
      raise Api::Denied.new(reason: "unconfigured") unless configured?
      raise Api::Invalid.new(reason: "name") unless whole?(@user_names, name)
      name
    end

    def group_name!(name : String) : String
      raise Api::Denied.new(reason: "unconfigured") unless configured?
      raise Api::Invalid.new(reason: "name") unless whole?(@group_names, name)
      name
    end

    # A name that may be looked up (it only has to be a plain name; whether
    # it is the service's is decided by its id).
    def plain_name!(name : String) : String
      raise Api::Denied.new(reason: "unconfigured") unless configured?
      plain = name.size <= 32 && name.matches?(/\A[A-Za-z0-9._][A-Za-z0-9._-]*\z/) && name.each_char.any? { |char| char != '.' }
      raise Api::Invalid.new(reason: "name") unless plain
      name
    end

    def uid!(uid : Int) : Int32
      raise Api::Denied.new(reason: "uid") unless @uids.includes?(uid)
      uid.to_i32
    end

    def gid!(gid : Int) : Int32
      raise Api::Denied.new(reason: "gid") unless @gids.includes?(gid)
      gid.to_i32
    end

    def home!(home : String) : String
      raise Api::Invalid.new(reason: "home") unless Policy.clean?(home) && home.count('/') >= 2
      raise Api::Denied.new(reason: "home") unless whole?(@homes, home)
      home
    end

    def shell!(shell : String) : String
      raise Api::Denied.new(reason: "shell") unless @shells.includes?(shell)
      shell
    end

    def login_class!(name : String) : String
      raise Api::Denied.new(reason: "login class") unless name.empty? || @login_classes.includes?(name)
      name
    end

    # *group* may be joined: its id is in the range, or it is listed.
    def member_group?(name : String, gid : Int) : Bool
      @gids.includes?(gid) || @member_groups.includes?(name)
    end

    # *keys* as the file content (one line per key, a final newline), each
    # checked: a known type, base64, a short plain comment, no options.
    def keys!(keys : Array(String)) : String
      raise Api::LimitExceeded.new(limit: "keys") if keys.size > @max_keys
      keys.each do |line|
        match = KEY_LINE.match(line)
        raise Api::Invalid.new(reason: "key") unless match && line.bytesize <= 2048
        raise Api::Denied.new(reason: "key type") unless @key_types.includes?(match[1])
      end
      text = keys.map { |line| "#{line}\n" }.join
      raise Api::LimitExceeded.new(limit: "size") if text.bytesize > MAX_KEYS_BYTES
      text
    end

    private def whole?(pattern : Regex, text : String) : Bool
      match = pattern.match(text)
      !match.nil? && match.begin == 0 && match.end == text.size
    end
  end
end
