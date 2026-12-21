require "../safe_fs"
require "./skel"

module FreeBSD::Users
  # The user and group files under a root prefix: `/` for the host, or
  # the root of a jail, a mounted disk or a staging directory (its `etc/`
  # holds master.passwd and group).
  #
  # Reading parses the files directly (no NSS: only local files, like a
  # jail's own database). Writing goes through libutil, as pw(8) does:
  # `pw_lock`, `pw_tmp`, `pw_copy`, then `pw_mkdb` (which runs
  # `pwd_mkdb(8)` with `-d <root>/etc`) for users, and `gr_lock`,
  # `gr_tmp`, `gr_copy`, `gr_mkdb` for groups. Two processes editing at
  # the same time are serialised by the lock; the loser gets a
  # `LockedError` instead of waiting. Every call re-reads the file under
  # the lock, so results never rest on a stale copy.
  #
  # ```
  # db = FreeBSD::Users::Database.new("/mnt/disk")
  # db.users.map(&.name)
  # db.add_user("alice", shell: "/bin/sh", groups: ["wheel"])
  # db.change_password("alice", "hunter2")
  # db.delete_user("alice")
  # ```
  class Database
    # Serialises edits in this process: libutil keeps the directory and
    # the lock in process-wide state.
    private LIBUTIL = Mutex.new

    # First uid and gid handed out by `add_user` / `add_group` and the
    # last one (pw(8) uses 1000..32000, adduser(8) starts at 1001).
    DEFAULT_ID_RANGE = 1001_u32..32000_u32

    getter root : String

    # How symlinks inside *root* are treated when homes are made and removed:
    # `Beneath` (default) follows relative links that stay below the root (the
    # stock `/home -> usr/home`), `NoFollow` refuses every symlink. Links that
    # leave the root are never followed (see `SafeFS`).
    getter resolve : SafeFS::Resolve

    def initialize(@root : String = "/", @resolve : SafeFS::Resolve = SafeFS::Resolve::Beneath)
    end

    # The directory holding the files (`<root>/etc`).
    def etc : String
      File.join(@root, "etc")
    end

    def master_path : String
      File.join(etc, "master.passwd")
    end

    def group_path : String
      File.join(etc, "group")
    end

    # --- reading -------------------------------------------------------

    # All users. Reads master.passwd; when that is not readable (not root)
    # it falls back to passwd(5), where password, class, change and expire
    # are not available.
    def users : Array(User)
      text = begin
        File.read(master_path)
      rescue ex : File::AccessDeniedError
        passwd_text = File.read(File.join(etc, "passwd")) rescue raise PermissionError.new("users", "#{master_path}: #{ex.message}")
        return Parser.passwd(passwd_text)
      rescue File::NotFoundError
        raise NotFoundError.new("users", "#{master_path}: no such file")
      end
      Parser.master(text)
    end

    def user?(name : String) : User?
      users.find { |user| user.name == name }
    end

    def user?(uid : Int) : User?
      users.find { |user| user.uid == uid }
    end

    def user(name : String | Int) : User
      user?(name) || raise NotFoundError.new("user", "no such user: #{name}")
    end

    def groups : Array(Group)
      Parser.group(File.read(group_path))
    rescue File::NotFoundError
      raise NotFoundError.new("groups", "#{group_path}: no such file")
    rescue ex : File::AccessDeniedError
      raise PermissionError.new("groups", "#{group_path}: #{ex.message}")
    end

    def group?(name : String) : Group?
      groups.find { |group| group.name == name }
    end

    def group?(gid : Int) : Group?
      groups.find { |group| group.gid == gid }
    end

    def group(name : String | Int) : Group
      group?(name) || raise NotFoundError.new("group", "no such group: #{name}")
    end

    # The names of the groups *user* belongs to: its primary group first,
    # then every group listing it as a member.
    def groups_of(user : String) : Array(String)
      record = self.user(user)
      all = groups
      names = [] of String
      all.find { |group| group.gid == record.gid }.try { |group| names << group.name }
      all.each { |group| names << group.name if group.member?(user) && !names.includes?(group.name) }
      names
    end

    # The lowest unused uid in *range*.
    def next_uid(range : Range(UInt32, UInt32) = DEFAULT_ID_RANGE) : UInt32
      used = users.map(&.uid).to_set
      range.find { |id| !used.includes?(id) } || raise InvalidError.new("next_uid", "no free uid in #{range}")
    end

    # The lowest unused gid in *range*.
    def next_gid(range : Range(UInt32, UInt32) = DEFAULT_ID_RANGE) : UInt32
      used = groups.map(&.gid).to_set
      range.find { |id| !used.includes?(id) } || raise InvalidError.new("next_gid", "no free gid in #{range}")
    end

    # --- users ---------------------------------------------------------

    # Adds a user and returns it. Without *uid* the lowest free one is
    # taken. Without *gid*, a group named like the user is created
    # (*create_group*) with the same number when free, else the next free
    # one; with `create_group: false` the user gets *gid* 65533 (nogroup).
    # *password* is a crypt(3) hash (`FreeBSD::Crypt.sha512`), default
    # `*` (no password login); anything else raises `InvalidError`, the empty
    # string only with *allow_empty_password*. *home* must be a plain absolute
    # path. uid 0 or gid 0 (a second superuser) needs *allow_zero_id*. *groups* lists existing groups to add the
    # user to as a member. *create_home* makes the home directory (mode
    # 0755, owned by the user, filled from `<root>/usr/share/skel`), which
    # needs root to set the owner.
    def add_user(name : String, *, # ameba:disable Metrics/CyclomaticComplexity
                 uid : Int? = nil, gid : Int? = nil, password : String = "*", gecos : String = "",
                 home : String? = nil, shell : String = "/usr/sbin/nologin", login_class : String = "",
                 expire : Int = 0, create_group : Bool = true, groups member_of : Array(String) = [] of String,
                 create_home : Bool = false, allow_empty_password : Bool = false, allow_zero_id : Bool = false) : User
      Users.validate_name!(name, "user")
      Users.validate_password!(password, "user #{name} password", allow_empty: allow_empty_password)
      Users.validate_home!(home, "user #{name} home") if home
      raise ExistsError.new("add_user", "user #{name} exists") if user?(name)
      new_uid = uid ? id!(uid, "uid") : next_uid
      raise ExistsError.new("add_user", "uid #{new_uid} is in use") if user?(new_uid)
      if !allow_zero_id && (new_uid == 0 || gid == 0)
        raise InvalidError.new("add_user", "uid 0 / gid 0 is the superuser: pass allow_zero_id: true to create it")
      end
      member_of.each { |member_group| group(member_group) }

      new_gid = if gid
                  id!(gid, "gid")
                elsif create_group
                  raise ExistsError.new("add_user", "group #{name} exists") if group?(name)
                  wanted = group?(new_uid).nil? ? new_uid : next_gid
                  add_group(name, gid: wanted)
                  wanted
                else
                  65533_u32
                end
      record = User.new(name, password, new_uid, new_gid, login_class, 0_i64, expire.to_i64, gecos,
        home || "/home/#{name}", shell)
      begin
        edit_master do |all|
          # Re-checked under the lock: another process may have won the race.
          raise ExistsError.new("add_user", "user #{name} exists") if all.any? { |other| other.name == name }
          raise ExistsError.new("add_user", "uid #{new_uid} is in use") if all.any? { |other| other.uid == new_uid }
          {nil, record}
        end
      rescue ex
        # Do not leave the private group behind.
        delete_group(name) if gid.nil? && create_group && group?(name).try(&.gid) == new_gid
        raise ex
      end
      begin
        member_of.each { |member_group| add_member(member_group, name) }
        # make_home removes a home it made itself when a later step fails.
        make_home(record) if create_home
      rescue ex
        # Undo the partial account: user, memberships, private group.
        begin
          delete_user(name, delete_group: gid.nil? && create_group)
        rescue
        end
        raise ex
      end
      record
    end

    # Changes the given fields of user *name* and returns the result.
    # *new_name* renames the user (and its entries in group member lists).
    def update_user(name : String, *, # ameba:disable Metrics/CyclomaticComplexity
                    new_name : String? = nil, uid : Int? = nil, gid : Int? = nil,
                    password : String? = nil, gecos : String? = nil, home : String? = nil, shell : String? = nil,
                    login_class : String? = nil, expire : Int? = nil,
                    allow_empty_password : Bool = false, allow_zero_id : Bool = false) : User
      Users.validate_password!(password, "user #{name} password", allow_empty: allow_empty_password) if password
      Users.validate_home!(home, "user #{name} home") if home
      result = nil
      edit_master do |all|
        old = all.find { |user| user.name == name } || raise NotFoundError.new("update_user", "no such user: #{name}")
        if new_name && new_name != name
          Users.validate_name!(new_name, "user")
          raise ExistsError.new("update_user", "user #{new_name} exists") if all.any? { |user| user.name == new_name }
        end
        if uid && all.any? { |user| user.uid == uid && user.name != name }
          raise ExistsError.new("update_user", "uid #{uid} is in use")
        end
        if !allow_zero_id && ((uid == 0 && old.uid != 0) || (gid == 0 && old.gid != 0))
          raise InvalidError.new("update_user", "uid 0 / gid 0 is the superuser: pass allow_zero_id: true")
        end
        result = old.with(name: new_name || old.name, uid: uid ? id!(uid, "uid") : old.uid, gid: gid ? id!(gid, "gid") : old.gid,
          password: password || old.password, gecos: gecos || old.gecos, home: home || old.home,
          shell: shell || old.shell, login_class: login_class || old.login_class,
          expire: expire ? expire.to_i64 : old.expire,
          change: password ? 0_i64 : old.change)
        {old, result}
      end
      updated = result || raise Error.new("update_user", "internal: no result")
      if updated.name != name
        begin
          rename_member(name, updated.name)
        rescue ex
          # Put the old name back (and the members already renamed) so a
          # failed rename does not leave the account and the groups apart.
          begin
            update_user(updated.name, new_name: name)
          rescue
          end
          raise ex
        end
      end
      updated
    end

    # Removes user *name*, and it from every group's member list. A group
    # named like the user is removed too when *delete_group* is set and
    # no other user has it as primary group. *remove_home* deletes the
    # home directory tree: only a plain absolute home at least two levels
    # deep (`/home/alice`; never `/`, `/home`, `/nonexistent`, nothing with
    # `..`), below *root*, without following symlinks (`SafeFS.remove_tree`),
    # and it does not cross onto another file system.
    def delete_user(name : String, *, delete_group : Bool = true, remove_home : Bool = false) : User
      removed = nil
      # A home that cannot be removed safely fails the call before anything is changed.
      user?(name).try { |existing| check_removable!(existing) } if remove_home
      edit_master do |all|
        old = all.find { |user| user.name == name } || raise NotFoundError.new("delete_user", "no such user: #{name}")
        removed = old
        {old, nil}
      end
      record = removed || raise Error.new("delete_user", "internal: no result")
      remove_member_everywhere(name)
      if delete_group
        own = group?(record.name)
        if own && own.gid == record.gid && own.members.empty? && users.none? { |user| user.gid == own.gid }
          self.delete_group(own.name)
        end
      end
      self.remove_home(record) if remove_home
      record
    end

    # Sets the password to the crypt(3) *hash* (see `FreeBSD::Crypt`).
    # Anything that is not `*`, `*LOCKED*...` or a crypt hash raises
    # `InvalidError`; `""` (no password needed to log in) only with
    # *allow_empty*.
    def set_password(name : String, hash : String, *, allow_empty : Bool = false) : User
      update_user(name, password: hash, allow_empty_password: allow_empty)
    end

    # Default SHA-512 crypt rounds of `change_password` (crypt(3) itself uses 5000).
    DEFAULT_ROUNDS = 100_000

    # Hashes *plain* with SHA-512 crypt (*rounds*, `DEFAULT_ROUNDS` by default)
    # and sets it. The plain text is a Crystal String and cannot be wiped.
    def change_password(name : String, plain : String, *, rounds : Int32? = DEFAULT_ROUNDS) : User
      set_password(name, Crypt.sha512(plain, rounds: rounds))
    end

    # Locks the account the way `pw lock` does (prefix `*LOCKED*` to the
    # hash). Returns false when it was locked already.
    def lock_user(name : String) : Bool
      user = self.user(name)
      return false if user.password.starts_with?("*LOCKED*")
      update_user(name, password: "*LOCKED*#{user.password}")
      true
    end

    # Reverses `lock_user`. Returns false when it was not locked.
    def unlock_user(name : String) : Bool
      user = self.user(name)
      return false unless user.password.starts_with?("*LOCKED*")
      update_user(name, password: user.password.lchop("*LOCKED*"))
      true
    end

    # --- groups --------------------------------------------------------

    # Adds a group (lowest free *gid* when omitted). *members* must exist
    # as users.
    def add_group(name : String, *, gid : Int? = nil, members : Array(String) = [] of String, password : String = "*") : Group
      Users.validate_name!(name, "group")
      raise ExistsError.new("add_group", "group #{name} exists") if group?(name)
      new_gid = gid ? id!(gid, "gid") : next_gid
      raise ExistsError.new("add_group", "gid #{new_gid} is in use") if group?(new_gid)
      unless members.empty?
        known = users.map(&.name)
        members.each { |member| raise NotFoundError.new("add_group", "no such user: #{member}") unless known.includes?(member) }
      end
      record = Group.new(name, password, new_gid, members.uniq)
      edit_group { |_| {nil, record} }
      record
    end

    # Changes the given fields of group *name*; *members* replaces the
    # list. Does not touch the *gid* of users that have the old one as
    # primary group.
    def update_group(name : String, *, # ameba:disable Metrics/CyclomaticComplexity
                     new_name : String? = nil, gid : Int? = nil, members : Array(String)? = nil,
                     password : String? = nil) : Group
      result = nil
      edit_group do |all|
        old = all.find { |group| group.name == name } || raise NotFoundError.new("update_group", "no such group: #{name}")
        if new_name && new_name != name
          Users.validate_name!(new_name, "group")
          raise ExistsError.new("update_group", "group #{new_name} exists") if all.any? { |group| group.name == new_name }
        end
        if gid && all.any? { |group| group.gid == gid && group.name != name }
          raise ExistsError.new("update_group", "gid #{gid} is in use")
        end
        result = old.with(name: new_name || old.name, gid: gid ? id!(gid, "gid") : old.gid,
          members: members || old.members, password: password || old.password)
        {old, result}
      end
      result || raise Error.new("update_group", "internal: no result")
    end

    # Removes group *name*. Refused while a user has it as primary group.
    def delete_group(name : String) : Group
      removed = nil
      edit_group do |all|
        old = all.find { |group| group.name == name } || raise NotFoundError.new("delete_group", "no such group: #{name}")
        if user = users.find { |other| other.gid == old.gid }
          raise InvalidError.new("delete_group", "group #{name} is the primary group of #{user.name}")
        end
        removed = old
        {old, nil}
      end
      removed || raise Error.new("delete_group", "internal: no result")
    end

    # Adds *user* to the member list of *group*. Returns false when it is
    # one already.
    def add_member(group : String, user : String) : Bool
      Users.validate_name!(user, "user")
      raise NotFoundError.new("add_member", "no such user: #{user}") unless user?(user)
      changed = false
      edit_group do |all|
        old = all.find { |other| other.name == group } || raise NotFoundError.new("add_member", "no such group: #{group}")
        next if old.member?(user)
        changed = true
        {old, old.with(members: old.members + [user])}
      end
      changed
    end

    # Removes *user* from the member list of *group*. Returns false when
    # it was not a member.
    def remove_member(group : String, user : String) : Bool
      changed = false
      edit_group do |all|
        old = all.find { |other| other.name == group } || raise NotFoundError.new("remove_member", "no such group: #{group}")
        next unless old.member?(user)
        changed = true
        {old, old.with(members: old.members - [user])}
      end
      changed
    end

    # --- internals -----------------------------------------------------

    private def id!(value : Int, what : String) : UInt32
      unless 0 <= value < UInt32::MAX
        raise InvalidError.new("validate", "#{what} out of range: #{value}")
      end
      value.to_u32
    end

    private def rename_member(old : String, new : String) : Nil
      groups.each do |group|
        next unless group.member?(old)
        update_group(group.name, members: group.members.map { |member| member == old ? new : member }.uniq!)
      end
    end

    private def remove_member_everywhere(user : String) : Nil
      groups.each { |group| remove_member(group.name, user) if group.member?(user) }
    end

    # Makes the home below the root with descriptors (`SafeFS`), owned by the
    # user from the first moment, and copies the skeleton without following
    # symlinks. Returns true when a directory was made. When a step after the
    # directory was made fails (owner, skeleton), the directory is removed
    # again (never a home that existed before) and the error is raised.
    private def make_home(user : User) : Bool
      make_home_unwrapped(user)
    rescue ex : SafeFS::Error
      raise SystemError.new("make_home", "#{user.home}: #{ex.message}", ex.errno)
    end

    private def make_home_unwrapped(user : User) : Bool
      return false if user.home == "/nonexistent"
      Users.validate_home!(user.home, "user #{user.name} home")
      parts = SafeFS.components(user.home)
      return false if parts.empty?
      last = parts.pop
      root_fd = SafeFS.open_dir(@root)
      begin
        parent = SafeFS.walk(root_fd, parts, resolve: @resolve, create: true)
        begin
          return false if SafeFS.lstat(parent, last)
          home = SafeFS.walk(parent, [last], resolve: @resolve, create: true, mode: 0o755, owner: {user.uid.to_i, user.gid.to_i})
        ensure
          LibC.close(parent)
        end
        begin
          check_owner(home, user)
          copy_skel(root_fd, home, user)
        rescue ex
          # The directory was made by this call (nothing was there before):
          # do not leave it half filled. Never reached for an existing home.
          begin
            SafeFS.remove_tree(@root, user.home, resolve: @resolve)
          rescue SafeFS::Error
          end
          raise ex
        ensure
          LibC.close(home)
        end
        true
      ensure
        LibC.close(root_fd)
      end
    end

    # The home must belong to the user now: a failed chown (not root) is an error.
    private def check_owner(fd : Int32, user : User) : Nil
      stat = uninitialized LibC::Stat
      raise SystemError.new("make_home", "fstat home failed", Errno.value) if LibC.fstat(fd, pointerof(stat)) != 0
      return if stat.st_uid == user.uid && stat.st_gid == user.gid
      raise PermissionError.new("make_home", "cannot give the home to #{user.uid}:#{user.gid} (needs root)")
    end

    # Copies `<root>/usr/share/skel` into the new home when it is a plain
    # directory (`SkelCopy`: regular files and directories only).
    private def copy_skel(root_fd : Int32, home : Int32, user : User) : Nil
      skel = begin
        SafeFS.walk(root_fd, ["usr", "share", "skel"], resolve: @resolve)
      rescue SafeFS::Error
        return
      end
      begin
        SkelCopy.copy_tree(skel, home, user.uid, user.gid)
      ensure
        LibC.close(skel)
      end
    end

    # True when the home is one that `remove_home` would delete. Validated
    # again here: the field may come from a hostile master.passwd.
    private def check_removable!(user : User) : Bool
      return false if {"/", "/nonexistent", ""}.includes?(user.home)
      Users.validate_home!(user.home, "user #{user.name} home")
      if SafeFS.components(user.home).size < 2
        raise InvalidError.new("remove_home", "refusing to remove #{user.home.inspect}: not a directory below a top-level one")
      end
      true
    end

    protected def remove_home(user : User) : Nil
      return unless check_removable!(user)
      SafeFS.remove_tree(@root, user.home, resolve: @resolve)
    rescue ex : SafeFS::Error
      raise SystemError.new("remove_home", "#{user.home}: #{ex.message}", ex.errno)
    end

    # Runs *block* under the master.passwd lock with the current users;
    # it returns `{old, new}` (new nil deletes, old nil appends).
    private def edit_master(& : Array(User) -> {User?, User?}?) : Nil
      {% if flag?(:freebsd) %}
        LIBUTIL.synchronize do
          raise Error.from_errno("pw_init", etc, Errno::EINVAL) if LibUsers.pw_init(etc, nil) != 0
          old_pw = new_pw = Pointer(Void).null
          lock = nil
          begin
            lock = lock_file(master_path, "pw_lock")
            change = yield Parser.master(File.read(master_path))
            next unless change
            old, new = change
            # Scan (validate) first: the temp file of pw_tmp is opened only when
            # nothing else can fail before pw_copy takes over its descriptor.
            old_pw = scan_pw(old.to_line) if old
            new_pw = scan_pw(new.to_line) if new
            tmp = LibUsers.pw_tmp(-1)
            raise Error.from_errno("pw_tmp", master_path) if tmp < 0
            if LibUsers.pw_copy(lock.fd, tmp, new_pw, old_pw) != 0
              raise Error.from_errno("pw_copy", master_path)
            end
            raise DatabaseError.new("pw_mkdb", "pwd_mkdb failed for #{master_path}") if LibUsers.pw_mkdb(nil) != 0
          ensure
            ::LibC.free(old_pw)
            ::LibC.free(new_pw)
            lock.try(&.close)
            LibUsers.pw_fini
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The same for the group file, with `gr_*`.
    private def edit_group(& : Array(Group) -> {Group?, Group?}?) : Nil
      {% if flag?(:freebsd) %}
        LIBUTIL.synchronize do
          raise Error.from_errno("gr_init", etc, Errno::EINVAL) if LibUsers.gr_init(etc, nil) != 0
          old_gr = new_gr = Pointer(Void).null
          lock = nil
          begin
            lock = lock_file(group_path, "gr_lock")
            change = yield Parser.group(File.read(group_path))
            next unless change
            old, new = change
            old_gr = scan_gr(old.to_line) if old
            new_gr = scan_gr(new.to_line) if new
            tmp = LibUsers.gr_tmp(-1)
            raise Error.from_errno("gr_tmp", group_path) if tmp < 0
            if LibUsers.gr_copy(lock.fd, tmp, new_gr, old_gr) != 0
              raise Error.from_errno("gr_copy", group_path)
            end
            raise DatabaseError.new("gr_mkdb", "gr_mkdb failed for #{group_path}") if LibUsers.gr_mkdb != 0
          ensure
            ::LibC.free(old_gr)
            ::LibC.free(new_gr)
            lock.try(&.close)
            LibUsers.gr_fini
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    {% if flag?(:freebsd) %}
      # The lock of pw_lock(3) / gr_lock(3): an exclusive flock(2) on the
      # file itself, the same one vipw(8) and pw(8) take. libutil's own
      # pw_lock calls errx(3) and exits the whole process when the file is
      # busy (and prints to stderr), which a library must not do, so the
      # lock is taken here and libutil does the rest. Never blocks.
      private def lock_file(path : String, op : String) : File
        file = File.new(path, "r")
        if ::LibC.flock(file.fd, ::LibC::FlockOp::EX | ::LibC::FlockOp::NB) != 0
          errno = Errno.value
          file.close
          raise Error.from_errno(op, path, errno)
        end
        # pwd_mkdb replaces the file by rename: a lock won on the old, now
        # unlinked inode excludes nobody. Refuse when the path moved on.
        held = uninitialized ::LibC::Stat
        current = uninitialized ::LibC::Stat
        if ::LibC.fstat(file.fd, pointerof(held)) != 0 || ::LibC.stat(path, pointerof(current)) != 0 ||
           held.st_ino != current.st_ino || held.st_dev != current.st_dev
          file.close
          raise LockedError.new(op, "#{op} #{path}: replaced while waiting for the lock (retry)", Errno::EWOULDBLOCK)
        end
        file
      rescue ex : File::Error
        raise Error.from_errno(op, path, ex.os_error.as?(Errno) || Errno::EIO)
      end

      private def scan_pw(line : String) : Void*
        pw = LibUsers.pw_scan(line, LibUsers::PWSCAN_MASTER)
        raise InvalidError.new("pw_scan", "libutil rejected the passwd line for #{line.partition(':')[0]}") if pw.null?
        pw
      end

      private def scan_gr(line : String) : Void*
        gr = LibUsers.gr_scan(line)
        raise InvalidError.new("gr_scan", "libutil rejected the group line for #{line.partition(':')[0]}") if gr.null?
        gr
      end
    {% end %}
  end
end
