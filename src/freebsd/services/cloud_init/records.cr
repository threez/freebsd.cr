require "yaml"
require "../../nvlist"
require "../../cloud_init"
require "../cloud_wire"

module FreeBSD::Services::CloudInit
  # The wire form of the cloud-init types (`FreeBSD::CloudInit::MetaData`,
  # `UserData`, `NetworkConfig`, `RearmResult`): plain `NVList::Serializable`
  # records with the same fields, so a client sends exactly what it would pass
  # to the in-process classes. `Records::Meta.from(meta)` turns a class into its
  # record, `#to_model` back; the service decodes with `#to_model`.
  #
  # Two things differ from the classes:
  #
  # - The `allow_plaintext_passwords` / `allow_private_keys` switches are not
  #   fields: they are policy of the service (`Server.new`), never a client's
  #   choice.
  # - `extra` (arbitrary YAML keys) carries each value as YAML text and is
  #   refused unless the server was built with `allow_extra: true`.
  module Records
    private alias CI = ::FreeBSD::CloudInit

    # Turns the `extra` map of a model into wire text.
    def self.extra_to_wire(extra : Hash(String, YAML::Any)) : Hash(String, String)
      result = {} of String => String
      extra.each { |key, value| result[key] = value.to_yaml }
      result
    end

    # Parses wire `extra` text back into YAML values.
    def self.extra_from_wire(extra : Hash(String, String)) : Hash(String, YAML::Any)
      result = {} of String => YAML::Any
      extra.each do |key, text|
        result[key] = YAML.parse(text)
      rescue YAML::ParseException
        raise CI::ValidationError.new("extra #{key.inspect}: not valid YAML")
      end
      result
    end

    record Meta,
      instance_id : String,
      local_hostname : String?,
      hostname : String?,
      uuid : String?,
      public_keys : Array(String),
      extra : Hash(String, String) do
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @public_keys : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::StringMap)]
      @extra : Hash(String, String)

      def self.from(meta : CI::MetaData) : Meta
        new(meta.instance_id, meta.local_hostname, meta.hostname, meta.uuid, meta.public_keys.dup,
          Records.extra_to_wire(meta.extra))
      end

      def to_model : CI::MetaData
        model = CI::MetaData.new(instance_id, local_hostname: local_hostname, hostname: hostname,
          public_keys: public_keys.dup, uuid: uuid)
        model.extra = Records.extra_from_wire(extra)
        model
      end
    end

    record Group, name : String, members : Array(String) do
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @members : Array(String)

      def to_model : CI::Group
        CI::Group.new(name, members.dup)
      end
    end

    # An entry of `users:`: either the plain string (`plain`, as `"default"`)
    # or a user with the fields of `FreeBSD::CloudInit::User`.
    record UserEntry,
      plain : String?,
      name : String,
      gecos : String?,
      homedir : String?,
      shell : String?,
      primary_group : String?,
      passwd : String?,
      plain_text_passwd : String?,
      sudo : String?,
      doas : String?,
      no_create_home : Bool?,
      lock_passwd : Bool?,
      groups : Array(String),
      ssh_authorized_keys : Array(String) do
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @groups : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @ssh_authorized_keys : Array(String)

      def self.from(user : CI::User | String) : UserEntry
        if user.is_a?(String)
          return new(user, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, [] of String, [] of String)
        end
        new(nil, user.name, user.gecos, user.homedir, user.shell, user.primary_group, user.passwd,
          user.plain_text_passwd, user.sudo, user.doas, user.no_create_home, user.lock_passwd,
          user.groups.dup, user.ssh_authorized_keys.dup)
      end

      def to_model : CI::User | String
        if text = plain
          return text
        end
        user = CI::User.new(name, gecos: gecos, homedir: homedir, shell: shell, groups: groups.dup,
          primary_group: primary_group, sudo: sudo, doas: doas, lock_passwd: lock_passwd,
          no_create_home: no_create_home)
        user.passwd = passwd
        user.plain_text_passwd = plain_text_passwd
        user.ssh_authorized_keys = ssh_authorized_keys.dup
        user
      end
    end

    record ChpasswdUser, name : String, password : String, type : String? do
      include ::FreeBSD::NVList::Serializable

      def to_model : CI::ChpasswdUser
        CI::ChpasswdUser.new(name, password, type)
      end
    end

    record Chpasswd, expire : Bool?, users : Array(ChpasswdUser) do
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::ListOf(::FreeBSD::Services::CloudInit::Records::ChpasswdUser))]
      @users : Array(ChpasswdUser)

      def self.from(model : CI::Chpasswd) : Chpasswd
        new(model.expire, model.users.map { |user| ChpasswdUser.new(user.name, user.password, user.type) })
      end

      def to_model : CI::Chpasswd
        CI::Chpasswd.new(users.map(&.to_model), expire)
      end
    end

    record WriteFile,
      path : String,
      content : String?,
      permissions : String?,
      owner : String?,
      encoding : String?,
      append : Bool?,
      defer : Bool? do
      include ::FreeBSD::NVList::Serializable

      def to_model : CI::WriteFile
        file = CI::WriteFile.new(path, content, permissions: permissions, owner: owner, append: append, defer: defer)
        file.encoding = encoding
        file
      end
    end

    record Ntp, enabled : Bool?, servers : Array(String), pools : Array(String) do
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @servers : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @pools : Array(String)

      def to_model : CI::Ntp
        CI::Ntp.new(servers.dup, pools.dup, enabled)
      end
    end

    # `condition` is `condition_text` (a shell command) or `condition_flag`.
    record PowerState,
      mode : String,
      delay : String?,
      message : String?,
      condition_text : String?,
      condition_flag : Bool? do
      include ::FreeBSD::NVList::Serializable

      def to_model : CI::PowerState
        CI::PowerState.new(mode, delay, message, condition_text || condition_flag)
      end
    end

    # One row of `mounts:`.
    record MountRow, fields : Array(String) do
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @fields : Array(String)
    end

    record Ethernet,
      name : String,
      match_macaddress : String?,
      match_name : String?,
      match_driver : String?,
      set_name : String?,
      wakeonlan : Bool?,
      mtu : UInt64?,
      dhcp4 : Bool?,
      gateway4 : String?,
      gateway6 : String?,
      addresses : Array(String),
      nameserver_addresses : Array(String),
      nameserver_search : Array(String),
      extra : Hash(String, String) do
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @addresses : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @nameserver_addresses : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @nameserver_search : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::StringMap)]
      @extra : Hash(String, String)

      def self.from(name : String, model : CI::Ethernet) : Ethernet
        new(name, model.match_macaddress, model.match_name, model.match_driver, model.set_name,
          model.wakeonlan, model.mtu.try(&.to_u64), model.dhcp4, model.gateway4, model.gateway6,
          model.addresses.dup, model.nameserver_addresses.dup, model.nameserver_search.dup,
          Records.extra_to_wire(model.extra))
      end

      def to_model : CI::Ethernet
        model = CI::Ethernet.new(dhcp4: dhcp4, addresses: addresses.dup, gateway4: gateway4, gateway6: gateway6,
          mtu: mtu.try { |value| Int32.new(value) }, match_macaddress: match_macaddress,
          match_name: match_name, match_driver: match_driver, set_name: set_name)
        model.wakeonlan = wakeonlan
        model.nameserver_addresses = nameserver_addresses.dup
        model.nameserver_search = nameserver_search.dup
        model.extra = Records.extra_from_wire(extra)
        model
      end
    end

    record Network, ethernets : Array(Ethernet) do
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::ListOf(::FreeBSD::Services::CloudInit::Records::Ethernet))]
      @ethernets : Array(Ethernet)

      def self.from(model : CI::NetworkConfig) : Network
        new(model.ethernets.map { |name, ethernet| Ethernet.from(name, ethernet) })
      end

      def to_model : CI::NetworkConfig
        model = CI::NetworkConfig.new
        ethernets.each { |ethernet| model.ethernet(ethernet.name, ethernet.to_model) }
        model
      end
    end

    record UserData,
      hostname : String?,
      fqdn : String?,
      timezone : String?,
      locale : String?,
      keyboard_layout : String?,
      keyboard_variant : String?,
      final_message : String?,
      disable_root_opts : String?,
      manage_etc_hosts : Bool?,
      ssh_deletekeys : Bool?,
      ssh_pwauth : Bool?,
      disable_root : Bool?,
      allow_public_ssh_keys : Bool?,
      package_update : Bool?,
      package_upgrade : Bool?,
      chpasswd : Chpasswd?,
      ntp : Ntp?,
      power_state : PowerState?,
      network : Network?,
      groups : Array(Group),
      users : Array(UserEntry),
      write_files : Array(WriteFile),
      mounts : Array(MountRow),
      ssh_authorized_keys : Array(String),
      bootcmd : Array(String),
      runcmd : Array(String),
      packages : Array(String),
      ca_certs_trusted : Array(String),
      ssh_keys : Hash(String, String),
      extra : Hash(String, String) do
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::ListOf(::FreeBSD::Services::CloudInit::Records::Group))]
      @groups : Array(Group)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::ListOf(::FreeBSD::Services::CloudInit::Records::UserEntry))]
      @users : Array(UserEntry)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::ListOf(::FreeBSD::Services::CloudInit::Records::WriteFile))]
      @write_files : Array(WriteFile)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::ListOf(::FreeBSD::Services::CloudInit::Records::MountRow))]
      @mounts : Array(MountRow)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @ssh_authorized_keys : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @bootcmd : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @runcmd : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @packages : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @ca_certs_trusted : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::StringMap)]
      @ssh_keys : Hash(String, String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::StringMap)]
      @extra : Hash(String, String)

      def self.from(data : CI::UserData) : UserData
        condition = data.power_state.try(&.condition)
        power = data.power_state.try do |state|
          PowerState.new(state.mode, state.delay, state.message,
            condition.is_a?(String) ? condition : nil, condition.is_a?(Bool) ? condition : nil)
        end
        new(data.hostname, data.fqdn, data.timezone, data.locale, data.keyboard_layout,
          data.keyboard_variant, data.final_message, data.disable_root_opts,
          data.manage_etc_hosts, data.ssh_deletekeys, data.ssh_pwauth, data.disable_root,
          data.allow_public_ssh_keys, data.package_update, data.package_upgrade,
          data.chpasswd.try { |chpasswd| Chpasswd.from(chpasswd) },
          data.ntp.try { |ntp| Ntp.new(ntp.enabled, ntp.servers.dup, ntp.pools.dup) },
          power,
          data.network.try { |network| Network.from(network) },
          data.groups.map { |group| Group.new(group.name, group.members.dup) },
          data.users.map { |user| UserEntry.from(user) },
          data.write_files.map do |file|
            WriteFile.new(file.path, file.content, file.permissions, file.owner, file.encoding, file.append, file.defer)
          end,
          data.mounts.map { |row| MountRow.new(row.dup) },
          data.ssh_authorized_keys.dup, data.bootcmd.dup, data.runcmd.dup, data.packages.dup,
          data.ca_certs_trusted.dup, data.ssh_keys.dup, Records.extra_to_wire(data.extra))
      end

      # The document, with the service's policy switches applied.
      def to_model(*, allow_plaintext_passwords : Bool = false, allow_private_keys : Bool = false) : CI::UserData
        data = CI::UserData.new
        data.hostname = hostname
        data.fqdn = fqdn
        data.timezone = timezone
        data.locale = locale
        data.keyboard_layout = keyboard_layout
        data.keyboard_variant = keyboard_variant
        data.final_message = final_message
        data.disable_root_opts = disable_root_opts
        data.manage_etc_hosts = manage_etc_hosts
        data.ssh_deletekeys = ssh_deletekeys
        data.ssh_pwauth = ssh_pwauth
        data.disable_root = disable_root
        data.allow_public_ssh_keys = allow_public_ssh_keys
        data.package_update = package_update
        data.package_upgrade = package_upgrade
        data.chpasswd = chpasswd.try(&.to_model)
        data.ntp = ntp.try(&.to_model)
        data.power_state = power_state.try(&.to_model)
        data.network = network.try(&.to_model)
        data.groups = groups.map(&.to_model)
        data.users = users.map(&.to_model)
        data.write_files = write_files.map(&.to_model)
        data.mounts = mounts.map(&.fields.dup)
        data.ssh_authorized_keys = ssh_authorized_keys.dup
        data.bootcmd = bootcmd.dup
        data.runcmd = runcmd.dup
        data.packages = packages.dup
        data.ca_certs_trusted = ca_certs_trusted.dup
        data.ssh_keys = ssh_keys.dup
        data.extra = Records.extra_from_wire(extra)
        data.allow_plaintext_passwords = allow_plaintext_passwords
        data.allow_private_keys = allow_private_keys
        data
      end
    end

    # What `rearm` did, as `FreeBSD::CloudInit::RearmResult`.
    record Rearmed,
      firstboot : Bool,
      hostid : Bool,
      host_keys : Array(String),
      authorized_keys : Array(String),
      cache : Array(String) do
      include ::FreeBSD::NVList::Serializable

      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @host_keys : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @authorized_keys : Array(String)
      @[::FreeBSD::NVList::Field(converter: ::FreeBSD::Services::CloudWire::Strings)]
      @cache : Array(String)

      def self.from(result : CI::RearmResult) : Rearmed
        new(result.firstboot, result.hostid, result.host_keys, result.authorized_keys, result.cache)
      end

      def to_model : CI::RearmResult
        CI::RearmResult.new(firstboot, host_keys, authorized_keys, cache, hostid)
      end
    end
  end
end
