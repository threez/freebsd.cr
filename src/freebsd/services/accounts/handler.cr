require "./api"
require "./policy"
require "../trusted_root"
require "../../users"
require "../../jail"
require "../../safe_fs"

module FreeBSD::Services::Accounts
  # The accounts service: wraps `FreeBSD::Users::Database` (libutil, as pw(8))
  # and `FreeBSD::SafeFS`. It runs as a root process without `cap_enter`
  # (pwd_mkdb and chown need root and the file system). Every request is
  # checked by the `Policy` first. The jail root and everything above it must
  # be trusted (`TrustedRoot`), `etc` and the user and group files must be real
  # directories and files (a link there would point libutil at the host), and
  # the files are only edited while no jail runs at that root. Only accounts
  # and groups whose ids lie in the policy's ranges are ever listed, changed or
  # removed.
  #
  # ```
  # policy = FreeBSD::Services::Accounts::Policy.new(
  #   root_prefixes: ["/jails"], user_names: /app[0-9]*/, group_names: /app[0-9]*/,
  #   uids: 2000..2999, gids: 2000..2999, homes: /\/home\/[a-z0-9]+/, shells: ["/bin/sh"])
  # server = FreeBSD::Services::Accounts::Server.new(policy)
  # ```
  class Server < Api::Handler
    getter policy : Policy

    # Entries of `<root>/etc` that must not be links before the files are edited.
    ETC_FILES = {"master.passwd", "passwd", "group", "pwd.db", "spwd.db", "pwd.db.tmp", "spwd.db.tmp"}

    def initialize(@policy : Policy = Policy.new)
      @lock = Mutex.new
    end

    def add_group(root : String, name : String, gid : Int32) : Bool
      root = @policy.root!(root)
      name = @policy.group_name!(name)
      gid = @policy.gid!(gid)
      edit(root, "add_group") do |db|
        if existing = db.group?(name)
          next false if existing.gid == gid
          raise Api::Exists.new(what: "group")
        end
        raise Api::Exists.new(what: "gid") if db.group?(gid)
        db.add_group(name, gid: gid)
        true
      end
    end

    def delete_group(root : String, name : String) : Bool
      root = @policy.root!(root)
      name = @policy.plain_name!(name)
      edit(root, "delete_group") do |db|
        group = db.group?(name) || next false
        @policy.gid!(group.gid)
        db.delete_group(name)
        true
      end
    end

    def add_user(root : String, name : String, uid : Int32, gid : Int32, home : String, shell : String,
                 login_class : String, groups : Array(String), create_home : Bool) : Bool
      root = @policy.root!(root)
      name = @policy.user_name!(name)
      uid = @policy.uid!(uid)
      gid = @policy.gid!(gid)
      home = @policy.home!(home)
      shell = @policy.shell!(shell)
      login_class = @policy.login_class!(login_class)
      groups = groups.uniq
      groups.each { |group| @policy.plain_name!(group) }
      edit(root, "add_user") do |db|
        raise Api::Denied.new(reason: "gid unknown") unless db.group?(gid)
        if existing = db.user?(name)
          next false if same_user?(existing, uid, gid, home, shell, login_class) && member_of?(db, name, groups)
          raise Api::Exists.new(what: "user")
        end
        raise Api::Exists.new(what: "uid") if db.user?(uid)
        raise Api::LimitExceeded.new(limit: "users") if owned(db).size >= @policy.max_users
        groups.each do |group|
          known = db.group?(group) || raise Api::Denied.new(reason: "group")
          raise Api::Denied.new(reason: "group") unless @policy.member_group?(group, known.gid)
        end
        db.add_user(name, uid: uid, gid: gid, home: home, shell: shell, login_class: login_class,
          groups: groups, create_home: create_home)
        true
      end
    end

    def delete_user(root : String, name : String, remove_home : Bool) : Bool
      root = @policy.root!(root)
      name = @policy.plain_name!(name)
      raise Api::Denied.new(reason: "remove home") if remove_home && !@policy.remove_home?
      edit(root, "delete_user") do |db|
        user = db.user?(name) || next false
        @policy.uid!(user.uid)
        @policy.gid!(user.gid) if remove_home # never walk a home for an account whose group is not ours
        @policy.home!(user.home) if remove_home
        db.delete_user(name, delete_group: false, remove_home: remove_home)
        true
      end
    end

    def add_member(root : String, group : String, user : String) : Bool
      root = @policy.root!(root)
      group = @policy.plain_name!(group)
      user = @policy.plain_name!(user)
      edit(root, "add_member") do |db|
        record = db.group?(group) || raise Api::Denied.new(reason: "group")
        raise Api::Denied.new(reason: "group") unless @policy.member_group?(group, record.gid)
        @policy.uid!((db.user?(user) || raise Api::Denied.new(reason: "user")).uid)
        db.add_member(group, user)
      end
    end

    def remove_member(root : String, group : String, user : String) : Bool
      root = @policy.root!(root)
      group = @policy.plain_name!(group)
      user = @policy.plain_name!(user)
      edit(root, "remove_member") do |db|
        record = db.group?(group) || raise Api::Denied.new(reason: "group")
        raise Api::Denied.new(reason: "group") unless @policy.member_group?(group, record.gid)
        @policy.uid!((db.user?(user) || raise Api::Denied.new(reason: "user")).uid)
        db.remove_member(group, user)
      end
    end

    def set_authorized_keys(root : String, name : String, keys : Array(String)) : Bool
      root = @policy.root!(root)
      name = @policy.plain_name!(name)
      text = @policy.keys!(keys)
      @lock.synchronize do
        guarded("set_authorized_keys") do
          trusted_directory!(root)
          db = database(root)
          user = db.user?(name) || raise Api::Denied.new(reason: "user")
          @policy.uid!(user.uid)
          @policy.home!(user.home)
          write_keys(root, user, text)
        end
      end
    end

    def accounts(root : String) : Array(Account)
      root = @policy.root!(root)
      @lock.synchronize do
        guarded("accounts") do
          trusted_directory!(root)
          owned(database(root)).map do |user|
            Account.new(user.name, user.uid.to_i32, user.gid.to_i32, user.home, user.shell, user.login_class)
          end
        end
      end
    end

    private def write_keys(root : String, user : ::FreeBSD::Users::User, text : String) : Bool
      home = user.home.lchop('/')
      ssh = "#{home}/.ssh"
      file = "#{ssh}/authorized_keys"
      owner = {user.uid.to_i, user.gid.to_i}
      resolve = ::FreeBSD::SafeFS::Resolve::Beneath
      # The home must exist: it is the user's, never made here.
      begin
        ::FreeBSD::SafeFS.with_parent(root, ssh, resolve: resolve) { |dir, name| ::FreeBSD::SafeFS.lstat(dir, name) }
      rescue ::FreeBSD::SafeFS::SymlinkError | ::FreeBSD::SafeFS::PathError
        raise Api::Denied.new(reason: "no home")
      rescue ::FreeBSD::SafeFS::Error
        raise Api::Denied.new(reason: "no home")
      end
      return false if current_keys(root, file, resolve) == text
      ::FreeBSD::SafeFS.mkdir_p(root, ssh, mode: 0o700, owner: owner, resolve: resolve)
      ::FreeBSD::SafeFS.write_file(root, file, text, mode: 0o600, owner: owner, resolve: resolve)
      true
    end

    # The file's content, nil when it (or `.ssh`) is missing.
    private def current_keys(root : String, file : String, resolve : ::FreeBSD::SafeFS::Resolve) : String?
      ::FreeBSD::SafeFS.read_file(root, file, max: Policy::MAX_KEYS_BYTES, resolve: resolve)
    rescue ex : ::FreeBSD::SafeFS::Error
      raise ex if ex.is_a?(::FreeBSD::SafeFS::SymlinkError) || ex.is_a?(::FreeBSD::SafeFS::PathError) || ex.is_a?(::FreeBSD::SafeFS::TooLargeError)
      nil
    end

    # Runs *block* with the database of *root*: the account files are changed
    # only when everything above is trusted, no jail runs there and the files
    # are what they should be. Serialised by one lock.
    private def edit(root : String, operation : String, & : ::FreeBSD::Users::Database -> T) : T forall T
      @lock.synchronize do
        guarded(operation) do
          trusted_directory!(root)
          raise Api::Denied.new(reason: "jail running") if @policy.require_stopped? && running?(root)
          check_etc!(root)
          yield database(root)
        end
      end
    end

    private def database(root : String) : ::FreeBSD::Users::Database
      check_etc!(root)
      ::FreeBSD::Users::Database.new(root, ::FreeBSD::SafeFS::Resolve::Beneath)
    end

    private def owned(db : ::FreeBSD::Users::Database) : Array(::FreeBSD::Users::User)
      db.users.select { |user| @policy.uids.includes?(user.uid) }
    end

    private def same_user?(user : ::FreeBSD::Users::User, uid : Int32, gid : Int32, home : String, shell : String, login_class : String) : Bool
      user.uid == uid && user.gid == gid && user.home == home && user.shell == shell && user.login_class == login_class
    end

    private def member_of?(db : ::FreeBSD::Users::Database, name : String, groups : Array(String)) : Bool
      groups.all? { |group| db.group?(group).try(&.member?(name)) }
    end

    # A jail (also one that is stopping) has this directory as its path.
    private def running?(root : String) : Bool
      ::FreeBSD::Jail.all(dying: true).any? { |jail| jail.path.chomp('/') == root }
    end

    # `<root>/etc` is a real directory and the files libutil and pwd_mkdb
    # touch there are not links (a link would send root's edit to the host).
    private def check_etc!(root : String) : Nil
      root_fd = ::FreeBSD::SafeFS.open_dir(root)
      begin
        etc = begin
          ::FreeBSD::SafeFS.walk(root_fd, ["etc"])
        rescue ::FreeBSD::SafeFS::SymlinkError
          raise Api::Denied.new(reason: "etc is not a directory")
        end
        begin
          ETC_FILES.each do |name|
            stat = ::FreeBSD::SafeFS.lstat(etc, name) || next
            raise Api::Denied.new(reason: "link in etc") unless ::FreeBSD::SafeFS.regular?(stat)
          end
        ensure
          LibC.close(etc)
        end
      ensure
        LibC.close(root_fd)
      end
    end

    private def trusted_directory!(path : String) : Nil
      reason = TrustedRoot.verify(path)
      return unless reason
      STDERR.puts "accounts service: #{reason} at or above #{path}"
      raise Api::Denied.new(reason: reason)
    end

    private def guarded(operation : String, &)
      yield
    rescue ex : Api::Denied | Api::Invalid | Api::LimitExceeded | Api::Exists | Api::Failed
      raise ex
    rescue ex : ::FreeBSD::Users::InvalidError
      STDERR.puts "accounts service: #{operation}: #{ex.message}"
      raise Api::Invalid.new(reason: "field")
    rescue ex : ::FreeBSD::Users::ExistsError
      STDERR.puts "accounts service: #{operation}: #{ex.message}"
      raise Api::Exists.new(what: "account")
    rescue ex : ::FreeBSD::SafeFS::SymlinkError | ::FreeBSD::SafeFS::NotRegularError | ::FreeBSD::SafeFS::PathError | ::FreeBSD::SafeFS::TooLargeError
      STDERR.puts "accounts service: #{operation}: #{ex.class}: #{ex.message}"
      raise Api::Denied.new(reason: "not a regular file or symlink in the way")
    rescue ex
      STDERR.puts "accounts service: #{operation}: #{ex.class}: #{ex.message}"
      raise Api::Failed.new(operation: operation)
    end
  end
end
