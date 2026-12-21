module FreeBSD::Users
  # Longest user or group name pw(8) accepts (MAXLOGNAME - 1).
  MAX_NAME = 32

  # A passwd entry, a row of master.passwd(5).
  #
  # *password* is the crypt(3) hash (`*` locks the account without
  # disabling login by key, `*LOCKED*` prefixes a locked hash). *change*
  # and *expire* are seconds since the epoch, 0 for never. *login_class*
  # is the login.conf(5) class, empty for none.
  record User,
    name : String,
    password : String,
    uid : UInt32,
    gid : UInt32,
    login_class : String,
    change : Int64,
    expire : Int64,
    gecos : String,
    home : String,
    shell : String do
    # The master.passwd(5) line, without newline. Raises `InvalidError`
    # when a field cannot be written (a `:` or newline in it, a bad name).
    def to_line : String
      Users.validate_name!(name, "user")
      {password, login_class, gecos, home, shell}.each { |field| Users.validate_field!(field, "user #{name}") }
      "#{name}:#{password}:#{uid}:#{gid}:#{login_class}:#{change}:#{expire}:#{gecos}:#{home}:#{shell}"
    end

    # The passwd(5) line as pwd_mkdb(8) writes /etc/passwd: the password
    # field is `*` when it is hashed or locked.
    def to_passwd_line : String
      "#{name}:*:#{uid}:#{gid}:#{gecos}:#{home}:#{shell}"
    end

    # The account has an expiry date in the past.
    def expired?(now : Time = Time.utc) : Bool
      expire > 0 && expire <= now.to_unix
    end

    # No hash is set (an empty password field: login without password).
    def passwordless? : Bool
      password.empty?
    end

    # The password field starts with `*` (never matches any hash).
    def locked? : Bool
      password.starts_with?('*')
    end

    # The real name from the gecos field (the part before the first comma).
    def full_name : String
      gecos.split(',', 2).first
    end

    # Replaces the given fields; unchanged ones keep their value.
    def with(name : String = @name, password : String = @password, uid : UInt32 = @uid, gid : UInt32 = @gid,
             login_class : String = @login_class, change : Int64 = @change, expire : Int64 = @expire,
             gecos : String = @gecos, home : String = @home, shell : String = @shell) : User
      User.new(name, password, uid, gid, login_class, change, expire, gecos, home, shell)
    end
  end

  # A group entry, a row of group(5).
  record Group, name : String, password : String, gid : UInt32, members : Array(String) do
    # The group(5) line, without newline.
    def to_line : String
      Users.validate_name!(name, "group")
      Users.validate_field!(password, "group #{name}")
      members.each do |member|
        Users.validate_name!(member, "group #{name} member")
      end
      "#{name}:#{password}:#{gid}:#{members.join(',')}"
    end

    def member?(user : String) : Bool
      members.includes?(user)
    end

    def with(name : String = @name, password : String = @password, gid : UInt32 = @gid, members : Array(String) = @members) : Group
      Group.new(name, password, gid, members)
    end
  end

  # :nodoc:
  def self.validate_name!(name : String, what : String) : Nil
    unless name.size <= MAX_NAME && name.matches?(/\A[A-Za-z0-9._][A-Za-z0-9._-]*\$?\z/)
      raise InvalidError.new("validate", "invalid #{what} name #{name.inspect} (letters, digits, '.', '_' and '-', at most #{MAX_NAME} characters, not starting with '-')")
    end
  end

  # :nodoc:
  def self.validate_field!(value : String, what : String) : Nil
    if value.includes?(':') || value.includes?('\n') || value.includes?('\0')
      raise InvalidError.new("validate", "#{what}: field #{value.inspect} must not contain ':', newline or NUL")
    end
  end
end
