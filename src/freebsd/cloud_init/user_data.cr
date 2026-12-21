module FreeBSD::CloudInit
  # A group to create. With members it is written as `name: [members]`.
  class Group
    property name : String
    property members : Array(String)

    def initialize(@name : String, @members : Array(String) = [] of String)
    end

    # :nodoc:
    def to_cloud_any : YAML::Any
      return YAML::Any.new(name) if members.empty?
      map = YamlSupport.map
      map[YAML::Any.new(name)] = YamlSupport.any(members)
      YAML::Any.new(map)
    end
  end

  # A user of `users:`. nuageinit creates it with pw(8) and handles
  # `name`, `gecos`, `homedir`, `shell`, `groups`, `primary_group`,
  # `no_create_home`, `passwd` (a crypt hash), `plain_text_passwd`,
  # `lock_passwd`, `sudo`, `doas` and `ssh_authorized_keys`.
  class User
    property name : String
    property gecos : String?
    property homedir : String?
    property shell : String?
    property groups : Array(String) = [] of String
    property primary_group : String?
    property no_create_home : Bool?
    # A crypt(3) hash; see `#password=`.
    property passwd : String?
    # Stored through `pw usermod -h 0`: hashed by the system.
    property plain_text_passwd : String?
    property lock_passwd : Bool?
    # A sudoers rule body (`"ALL=(ALL) NOPASSWD:ALL"`), written for this user.
    property sudo : String?
    # A complete doas.conf rule; `%u` stands for the user name
    # (`"permit nopass %u"`).
    property doas : String?
    property ssh_authorized_keys : Array(String) = [] of String

    def initialize(@name : String, *, @gecos : String? = nil, @homedir : String? = nil,
                   @shell : String? = nil, @groups : Array(String) = [] of String,
                   @primary_group : String? = nil, @sudo : String? = nil, @doas : String? = nil,
                   @lock_passwd : Bool? = nil, @no_create_home : Bool? = nil)
    end

    # Sets `passwd` to the SHA-512 crypt hash of *plain* (see `Crypt.sha512`).
    def password=(plain : String) : String
      self.passwd = Crypt.sha512(plain)
      plain
    end

    # :nodoc:
    def to_cloud_any : YAML::Any
      map = YamlSupport.map
      YamlSupport.put(map, "name", name)
      YamlSupport.put(map, "gecos", gecos)
      YamlSupport.put(map, "homedir", homedir)
      YamlSupport.put(map, "shell", shell)
      YamlSupport.put(map, "groups", groups)
      YamlSupport.put(map, "primary_group", primary_group)
      YamlSupport.put(map, "no_create_home", no_create_home)
      YamlSupport.put(map, "passwd", passwd)
      YamlSupport.put(map, "plain_text_passwd", plain_text_passwd)
      YamlSupport.put(map, "lock_passwd", lock_passwd)
      YamlSupport.put(map, "sudo", sudo)
      YamlSupport.put(map, "doas", doas)
      YamlSupport.put(map, "ssh_authorized_keys", ssh_authorized_keys)
      YAML::Any.new(map)
    end
  end

  # A `chpasswd.users` entry. nuageinit treats the password as a crypt hash
  # (`pw usermod -H 0`) unless `type: text` is given (`-h 0`, hashed by the
  # system). `ChpasswdUser.new` picks `text` for anything that does not look
  # like a hash, so a plain password cannot end up stored verbatim.
  class ChpasswdUser
    property name : String
    property password : String
    property type : String?

    def initialize(@name : String, @password : String, @type : String? = nil)
      @type ||= Crypt.hash?(@password) || @password == "RANDOM" ? nil : "text"
    end

    # The password hashed with `Crypt.sha512`.
    def self.hashed(name : String, plain : String) : ChpasswdUser
      new(name, Crypt.sha512(plain))
    end

    # :nodoc:
    def to_cloud_any : YAML::Any
      map = YamlSupport.map
      YamlSupport.put(map, "name", name)
      YamlSupport.put(map, "password", password)
      YamlSupport.put(map, "type", type)
      YAML::Any.new(map)
    end
  end

  # The `chpasswd:` section.
  class Chpasswd
    property users : Array(ChpasswdUser) = [] of ChpasswdUser
    # Force a password change at first login.
    property expire : Bool?

    def initialize(@users : Array(ChpasswdUser) = [] of ChpasswdUser, @expire : Bool? = nil)
    end

    # :nodoc:
    def to_cloud_any : YAML::Any
      map = YamlSupport.map
      YamlSupport.put(map, "expire", expire)
      YamlSupport.put(map, "users", users)
      YAML::Any.new(map)
    end
  end

  # An entry of `write_files:`. nuageinit writes `content` (decoding
  # `encoding: b64`), applies `permissions` (`"0600"`) and `owner`
  # (`"user:group"`), appends with `append`, and with `defer: true` writes
  # after the network is up and users exist.
  class WriteFile
    property path : String
    property content : String?
    property permissions : String?
    property owner : String?
    property encoding : String?
    property append : Bool?
    property defer : Bool?

    def initialize(@path : String, @content : String? = nil, *, @permissions : String? = nil,
                   @owner : String? = nil, @append : Bool? = nil, @defer : Bool? = nil,
                   base64 : Bool = false)
      @encoding = "b64" if base64
    end

    # :nodoc:
    def to_cloud_any : YAML::Any
      map = YamlSupport.map
      YamlSupport.put(map, "path", path)
      YamlSupport.put(map, "content", content)
      YamlSupport.put(map, "permissions", permissions)
      YamlSupport.put(map, "owner", owner)
      YamlSupport.put(map, "encoding", encoding)
      YamlSupport.put(map, "append", append)
      YamlSupport.put(map, "defer", defer)
      YAML::Any.new(map)
    end
  end

  # The `ntp:` section, written to /etc/ntp.conf.
  class Ntp
    property servers : Array(String) = [] of String
    property pools : Array(String) = [] of String
    property enabled : Bool?

    def initialize(@servers : Array(String) = [] of String, @pools : Array(String) = [] of String,
                   @enabled : Bool? = nil)
    end

    # :nodoc:
    def to_cloud_any : YAML::Any
      map = YamlSupport.map
      YamlSupport.put(map, "enabled", enabled)
      YamlSupport.put(map, "servers", servers)
      YamlSupport.put(map, "pools", pools)
      YAML::Any.new(map)
    end
  end

  # The `power_state:` section (`shutdown -p|-r|-h`).
  class PowerState
    # `"poweroff"`, `"reboot"` or `"halt"`.
    property mode : String
    property delay : String?
    property message : String?
    # `false` to skip, or a shell command that must succeed.
    property condition : (String | Bool)?

    def initialize(@mode : String = "poweroff", @delay : String? = nil, @message : String? = nil,
                   @condition : (String | Bool)? = nil)
    end

    # :nodoc:
    def to_cloud_any : YAML::Any
      map = YamlSupport.map
      YamlSupport.put(map, "mode", mode)
      YamlSupport.put(map, "delay", delay)
      YamlSupport.put(map, "message", message)
      YamlSupport.put(map, "condition", condition)
      YAML::Any.new(map)
    end
  end

  # Typed `#cloud-config` user-data for nuageinit. Every field is optional
  # and written only when set.
  #
  # Keys nuageinit (FreeBSD 15.2) acts on are the typed properties;
  # anything else goes in `#extra` and is reported in `#warnings` (and
  # logged on `#to_yaml`) because nuageinit ignores it.
  #
  # ```
  # data = FreeBSD::CloudInit::UserData.new
  # data.hostname = "vm0"
  # data.packages << "tmux"
  # data.runcmd << "service sshd restart"
  # puts data.to_yaml
  # ```
  class UserData
    # The top-level keys /usr/libexec/nuageinit reads from user-data.
    SUPPORTED_KEYS = %w[
      allow_public_ssh_keys bootcmd ca_certs chpasswd disable_root disable_root_opts
      final_message fqdn groups hostname keyboard locale manage_etc_hosts mounts
      network ntp package_update package_upgrade packages phone_home power_state
      resolv_conf runcmd ssh_authkey_fingerprints ssh_authorized_keys ssh_deletekeys
      ssh_keys ssh_pwauth timezone users write_files
    ]

    # Values of `passwd:` that mark a locked account instead of a password.
    LOCKED_PASSWORDS = ["*", "!", "!!", "*LOCKED*"]

    property hostname : String?
    property fqdn : String?
    # `false` keeps nuageinit from rewriting /etc/hosts.
    property manage_etc_hosts : Bool?
    property timezone : String?
    property groups : Array(Group) = [] of Group
    # `"default"` (the `freebsd` user, see nuageinit) or a `User`.
    property users : Array(User | String) = [] of (User | String)
    # Authorized keys of the default user and root (see `disable_root`).
    property ssh_authorized_keys : Array(String) = [] of String
    # Host keys to install: `"ed25519_private"`, `"ed25519_public"`, ...
    property ssh_keys : Hash(String, String) = {} of String => String
    property ssh_deletekeys : Bool?
    property ssh_pwauth : Bool?
    property disable_root : Bool?
    property disable_root_opts : String?
    property allow_public_ssh_keys : Bool?
    property chpasswd : Chpasswd?
    property write_files : Array(WriteFile) = [] of WriteFile
    # Shell lines run early; written to a script after rc.conf was read,
    # so settings that need rc.conf belong in `/etc/rc.conf.d` instead.
    property bootcmd : Array(String) = [] of String
    # Shell lines run at the end of boot (rc.local time).
    property runcmd : Array(String) = [] of String
    property packages : Array(String) = [] of String
    property package_update : Bool?
    property package_upgrade : Bool?
    property ntp : Ntp?
    property locale : String?
    property keyboard_layout : String?
    property keyboard_variant : String?
    property final_message : String?
    property power_state : PowerState?
    property ca_certs_trusted : Array(String) = [] of String
    # `[device, mount point, fstype, options, dump, passno]` rows.
    property mounts : Array(Array(String)) = [] of Array(String)
    # Network config v2, applied when the seed has no `network-config` file.
    property network : NetworkConfig?
    # Any other key, written verbatim (and reported as ignored when
    # nuageinit does not read it).
    property extra = {} of String => YAML::Any
    # Opt in to clear-text passwords in the seed (`User#plain_text_passwd`,
    # a `User#passwd` that is no crypt hash, `chpasswd` passwords of type
    # `text`). Without it `#to_yaml` (and so `Seed#files`) raises
    # `PlaintextPasswordError`; prefer `Crypt.sha512`.
    property? allow_plaintext_passwords : Bool = false
    # Opt in to private SSH host keys (`ssh_keys["ed25519_private"]`, ...) in
    # the seed. Without it `#to_yaml` raises `PrivateKeyError`.
    property? allow_private_keys : Bool = false

    def initialize
    end

    # Raises unless the secrets in this document were allowed explicitly.
    def check_secrets! : Nil
      unless allow_plaintext_passwords?
        users.each do |user|
          next unless user.is_a?(User)
          if user.plain_text_passwd
            raise PlaintextPasswordError.new("user #{user.name}: plain_text_passwd would be stored in clear text in the seed; use Crypt.sha512 with passwd, or set allow_plaintext_passwords")
          end
          if (hash = user.passwd) && !Crypt.hash?(hash) && !LOCKED_PASSWORDS.includes?(hash)
            raise PlaintextPasswordError.new("user #{user.name}: passwd is not a crypt hash and would be stored verbatim; use Crypt.sha512, or set allow_plaintext_passwords")
          end
        end
        chpasswd.try &.users.each do |user|
          next if Crypt.hash?(user.password) || user.password == "RANDOM"
          raise PlaintextPasswordError.new("chpasswd user #{user.name}: the password is not a crypt hash and would be stored in clear text in the seed; use ChpasswdUser.hashed, or set allow_plaintext_passwords")
        end
      end
      unless allow_private_keys?
        if key = ssh_keys.keys.find(&.ends_with?("_private"))
          raise PrivateKeyError.new("ssh_keys[#{key.inspect}]: a private host key would be stored in the seed, readable by everything in the guest that can read the medium; set allow_private_keys to do it anyway")
        end
      end
    end

    # Problems with the content: ignored keys, plain passwords that would
    # be stored verbatim, network entries nuageinit skips.
    def warnings : Array(String)
      list = [] of String
      extra.each_key do |key|
        next if SUPPORTED_KEYS.includes?(key)
        list << "user-data key #{key.inspect} is ignored by nuageinit"
      end
      list << "hostname is ignored when fqdn is set" if hostname && fqdn
      password_warnings(list)
      network.try { |config| list.concat(config.warnings) }
      write_files.each do |file|
        encoding = file.encoding
        if file.content && encoding && encoding != "b64" && encoding != "base64"
          list << "write_files #{file.path}: encoding #{encoding.inspect} is not supported (only b64/base64)"
        end
      end
      list
    end

    private def password_warnings(list : Array(String)) : Nil
      users.each do |user|
        next unless user.is_a?(User)
        if (plain = user.passwd) && !Crypt.hash?(plain)
          list << "user #{user.name}: passwd is not a crypt hash and would be stored verbatim; use plain_text_passwd or Crypt.sha512"
        end
        if user.plain_text_passwd
          list << "user #{user.name}: plain_text_passwd is stored in clear text in the seed; use Crypt.sha512 and passwd instead"
        end
      end
      chpasswd.try &.users.each do |user|
        if user.type != "text" && !Crypt.hash?(user.password) && user.password != "RANDOM"
          list << "chpasswd user #{user.name}: not a hash and not type text, it would be stored verbatim"
        end
        if user.type == "text" && !Crypt.hash?(user.password) && user.password != "RANDOM"
          list << "chpasswd user #{user.name}: the password (type text) is stored in clear text in the seed; use Crypt.sha512"
        end
      end
      unless ssh_keys.empty?
        list << "ssh_keys: private host keys are stored in the seed, readable by everything in the guest that can read the medium; detach the seed after first boot"
      end
    end

    # `#cloud-config` plus the YAML document. Logs `#warnings` (once per
    # call) on `freebsd.cloud_init`. Raises `PlaintextPasswordError` or
    # `PrivateKeyError` for secrets that were not allowed (see
    # `#check_secrets!`).
    def to_yaml : String
      check_secrets!
      warnings.each { |warning| Log.warn { warning } }
      "#cloud-config\n" + YamlSupport.document(to_cloud_map)
    end

    # The top-level keys of a cloud-config document that nuageinit does not
    # read, for documents written by hand or by other tools.
    def self.unsupported_keys(yaml : String) : Array(String)
      parsed = YAML.parse(yaml)
      hash = parsed.as_h? || return [] of String
      hash.keys.compact_map(&.as_s?).reject { |key| SUPPORTED_KEYS.includes?(key) }
    end

    private def to_cloud_map : YamlSupport::Map
      map = YamlSupport.map
      YamlSupport.put(map, "hostname", hostname)
      YamlSupport.put(map, "fqdn", fqdn)
      YamlSupport.put(map, "manage_etc_hosts", manage_etc_hosts)
      YamlSupport.put(map, "timezone", timezone)
      YamlSupport.put(map, "locale", locale)
      if keyboard_layout
        keyboard = YamlSupport.map
        YamlSupport.put(keyboard, "layout", keyboard_layout)
        YamlSupport.put(keyboard, "variant", keyboard_variant)
        YamlSupport.put(map, "keyboard", YAML::Any.new(keyboard))
      end
      YamlSupport.put(map, "groups", groups)
      YamlSupport.put(map, "users", users)
      YamlSupport.put(map, "ssh_authorized_keys", ssh_authorized_keys)
      YamlSupport.put(map, "ssh_keys", ssh_keys)
      YamlSupport.put(map, "ssh_deletekeys", ssh_deletekeys)
      YamlSupport.put(map, "ssh_pwauth", ssh_pwauth)
      YamlSupport.put(map, "disable_root", disable_root)
      YamlSupport.put(map, "disable_root_opts", disable_root_opts)
      YamlSupport.put(map, "allow_public_ssh_keys", allow_public_ssh_keys)
      YamlSupport.put(map, "chpasswd", chpasswd)
      YamlSupport.put(map, "network", network)
      YamlSupport.put(map, "mounts", mounts)
      YamlSupport.put(map, "ntp", ntp)
      unless ca_certs_trusted.empty?
        certs = YamlSupport.map
        YamlSupport.put(certs, "trusted", ca_certs_trusted)
        YamlSupport.put(map, "ca_certs", YAML::Any.new(certs))
      end
      YamlSupport.put(map, "write_files", write_files)
      YamlSupport.put(map, "bootcmd", bootcmd)
      YamlSupport.put(map, "runcmd", runcmd)
      YamlSupport.put(map, "package_update", package_update)
      YamlSupport.put(map, "package_upgrade", package_upgrade)
      YamlSupport.put(map, "packages", packages)
      YamlSupport.put(map, "final_message", final_message)
      YamlSupport.put(map, "power_state", power_state)
      extra.each { |key, value| YamlSupport.put(map, key, value) }
      map
    end
  end
end
