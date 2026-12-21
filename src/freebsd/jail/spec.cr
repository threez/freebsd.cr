module FreeBSD::Jail
  # A declarative jail configuration, built with the DSL of `Jail.create`,
  # `Jail.spec`, `Jail.with` and `Handle#update`:
  #
  # ```
  # web = FreeBSD::Jail.create "web" do
  #   path "/jails/web"
  #   hostname "web.example.org"
  #   ip4 "192.0.2.10", "192.0.2.11" # or: ip4 :inherit / :disable
  #   ip6 :disable
  #   securelevel 3
  #   enforce_statfs 2
  #   children max: 0
  #   allow :raw_sockets, :mount_devfs # allow.raw_sockets, allow.mount.devfs
  #   deny :set_hostname               # allow.noset_hostname
  #   devfs_ruleset 4
  #   meta "role", "web"            # meta.role=web
  #   param "allow.mount.zfs", true # anything without a directive
  # end
  # ```
  #
  # `limit` and `limits` add rctl(8) resource limits for the jail (see
  # `FreeBSD::Rctl`). They are added before the jail is created, so they
  # apply from its first process on; an ephemeral jail (`Jail.with`) removes
  # them again when it ends:
  #
  # ```
  # FreeBSD::Jail.create "build" do
  #   path "/jails/build"
  #   limit :memoryuse, "2g"
  #   limits do
  #     maxproc 200
  #     pcpu 100
  #     writebps "50m", action: :throttle
  #   end
  # end
  # ```
  #
  # Every directive records a jail(8) parameter. Misspelled directives are
  # compile errors. Names given to `param` are checked against the kernel
  # when the jail is created or updated, before any jail is touched.
  class Spec
    getter name : String?
    # The rctl limits declared with `limit` / `limits`.
    getter limits = [] of Rctl::Limit
    # The filesystems declared with `mount` and friends; their paths are
    # inside the jail (relative to its `path`).
    getter mounts = [] of Mount::Spec
    # The devfs rules declared with `devfs_rules`.
    getter devfs_rules = [] of Devfs::Rule
    @cpus : Array(Int32)? = nil
    @domains : {Array(Int32), Cpuset::Policy}? = nil
    @devfs_number : Int32? = nil
    @devfs_number_given = false
    @devfs_default_mounts = Set(Int32).new
    @before_mount : Proc(String, Nil)? = nil
    # Interfaces moved into the jail's vnet, with their settings there.
    @vnet_interfaces = [] of {String, Net::Spec}
    @loopback = false
    @routes = Net::Routes.new

    def initialize(@name : String? = nil)
      @params = [] of {String, String?}
      set("name", name) if name
    end

    # The parameters in jail(8) syntax, in the order they were given.
    def params : Array({String, String?})
      @params.dup
    end

    def to_h : Hash(String, String?)
      @params.to_h
    end

    def [](param : String) : String?
      @params.find { |key, _| key == param }.try &.[1]
    end

    def has_key?(param : String) : Bool
      @params.any? { |key, _| key == param }
    end

    # Creates the jail (see `Jail.create`).
    def create(*, descriptor : Bool = false, owning : Bool = false) : Handle
      rules = add_limits
      mounted = [] of Mount::Spec
      defined_ruleset = nil
      begin
        defined_ruleset = define_devfs_rules
        mounted = mount_all
        handle = Jail.create_pairs(creation_params, descriptor || owning ? owning : nil)
        apply_cpus(handle)
        apply_vnet(handle)
        handle
      rescue ex
        mounted.reverse_each { |spec| Mount.unmount(spec.path, busy_timeout: 2.seconds) rescue nil }
        defined_ruleset.try { |set| set.clear rescue nil }
        @devfs_number = nil unless @devfs_number_given
        rules.each { |rule| Rctl.remove(rule) rescue nil }
        raise ex
      end
    end

    # Creates the jail with an owning descriptor, yields its handle and
    # removes the jail when the block ends (see `Jail.with`).
    def with(& : Handle -> T) : T forall T
      handle = create(owning: true)
      begin
        yield handle
      ensure
        handle.close
        teardown
      end
    end

    # Undoes what creating the jail set up besides the jail itself: unmounts
    # its filesystems, deletes the devfs ruleset of `devfs_rules` and removes
    # its rctl limits. `Jail.with` does this itself; call it after removing a
    # persistent jail created from the spec.
    def teardown : Nil
      unmount
      if (number = @devfs_number) && !@devfs_rules.empty?
        Devfs.ruleset(number).clear rescue nil
        @devfs_number = nil unless @devfs_number_given
      end
      remove_limits
    end

    # --- escape hatch -------------------------------------------------------

    # Sets any parameter by its jail(8) name. Values go through
    # `Jail.param_value`; a later setting of the same name replaces it.
    def param(name : String, value = nil) : self
      set(name, Jail.param_value(value))
    end

    # --- filesystem ---------------------------------------------------------

    # Root directory of the jail (create-only).
    def path(path : String | Path) : self
      set("path", path.to_s)
    end

    # `devfs_ruleset` used when devfs is mounted in the jail.
    def devfs_ruleset(ruleset : Int) : self
      set("devfs_ruleset", ruleset.to_s)
    end

    # `enforce_statfs` (0: all mounts visible, 1: below the root, 2: root only).
    def enforce_statfs(level : Int) : self
      set("enforce_statfs", level.to_s)
    end

    # --- identity ----------------------------------------------------------

    # Requests a specific jid (create-only).
    def jid(jid : Int) : self
      set("jid", jid.to_s)
    end

    def hostname(hostname : String) : self
      set("host.hostname", hostname)
    end

    def domainname(domainname : String) : self
      set("host.domainname", domainname)
    end

    def hostuuid(uuid : String) : self
      set("host.hostuuid", uuid)
    end

    def hostid(id : Int) : self
      set("host.hostid", id.to_s)
    end

    # Whether the jail has its own UTS namespace (`host=new`) or the host's.
    def host(mode : Sys) : self
      set("host", Jail.param_value(mode))
    end

    # Reported `uname -r` inside the jail (create-only).
    def osrelease(release : String) : self
      set("osrelease", release)
    end

    # Reported `__FreeBSD_version` inside the jail (create-only).
    def osreldate(date : Int) : self
      set("osreldate", date.to_s)
    end

    # --- network -----------------------------------------------------------

    # IPv4 addresses of the jail (`ip4.addr`); none means no IPv4.
    def ip4(*addresses : String | Socket::IPAddress) : self
      set("ip4.addr", Jail.param_value(addresses))
    end

    # IPv4 mode: `:inherit` (the host's stack), `:new` or `:disable`.
    def ip4(mode : Sys) : self
      set("ip4", Jail.param_value(mode))
    end

    # IPv6 addresses of the jail (`ip6.addr`); none means no IPv6.
    def ip6(*addresses : String | Socket::IPAddress) : self
      set("ip6.addr", Jail.param_value(addresses))
    end

    # IPv6 mode: `:inherit`, `:new` or `:disable`.
    def ip6(mode : Sys) : self
      set("ip6", Jail.param_value(mode))
    end

    # Gives the jail its own virtual network stack (create-only).
    def vnet(mode : Sys = Sys::New) : self
      set("vnet", Jail.param_value(mode))
    end

    # --- security ----------------------------------------------------------

    def securelevel(level : Int) : self
      set("securelevel", level.to_s)
    end

    # Maximum number of child jails (`children.max`).
    def children(*, max : Int) : self
      set("children.max", max.to_s)
    end

    # Grants `allow.*` permissions. `mount_<fs>` maps to `allow.mount.<fs>`;
    # strings are taken as-is (`"mount.zfs"`).
    #
    # ```
    # allow :raw_sockets, :mount, :mount_devfs, :mount_nullfs
    # ```
    def allow(*permissions : Symbol | String) : self
      permissions.each { |permission| set(allow_name(permission), "true") }
      self
    end

    # Revokes `allow.*` permissions (sent as `allow.no<perm>`).
    def deny(*permissions : Symbol | String) : self
      permissions.each { |permission| set(allow_name(permission), "false") }
      self
    end

    # SysV IPC namespaces: `:new` (private), `:inherit` (the host's) or `:disable`.
    def sysvmsg(mode : Sys = Sys::New) : self
      set("sysvmsg", Jail.param_value(mode))
    end

    # :ditto:
    def sysvsem(mode : Sys = Sys::New) : self
      set("sysvsem", Jail.param_value(mode))
    end

    # :ditto:
    def sysvshm(mode : Sys = Sys::New) : self
      set("sysvshm", Jail.param_value(mode))
    end

    # mac_do(4) credential rules for the jail's processes (`mac.do.rules`,
    # which implies `mac.do=new`): a rule string (`"uid=1001>uid=0"`,
    # several separated by `;`) or `FreeBSD::MAC::Do::Rule`s. Validated
    # here; the jail parameter needs the mac_do module.
    #
    # ```
    # mac_do "uid=1001>uid=0"
    # mac_do FreeBSD::MAC::Do.build { allow gid: "wheel", to: "uid=0" }
    # ```
    def mac_do(rules : String | Enumerable(MAC::Do::Rule)) : self
      text = rules.is_a?(String) ? MAC::Do.format(MAC::Do.parse(rules)) : MAC::Do.format(rules)
      set("mac.do.rules", text)
    end

    # mac_do mode: `:new` (own rules), `:inherit` (the parent's) or
    # `:disable`.
    def mac_do(mode : Sys) : self
      set("mac.do", Jail.param_value(mode))
    end

    # --- lifetime & metadata ----------------------------------------------

    # Keep the jail without processes. `create` defaults to true.
    def persist(value : Bool = true) : self
      set("persist", Jail.param_value(value))
    end

    # Sets (or with `nil` removes) a `meta.<key>` value: free-form metadata
    # readable only from outside the jail (FreeBSD 15).
    def meta(key : String, value : String?) : self
      set("meta.#{key}", value)
    end

    # Sets (or with `nil` removes) an `env.<key>` value: metadata readable
    # from inside the jail too (FreeBSD 15).
    def env(key : String, value : String?) : self
      set("env.#{key}", value)
    end

    # --- mounts --------------------------------------------------------------

    # Mounts directory `from` of the host into the jail at `at` (default: the
    # same path) with nullfs(5), before the jail is created:
    # `mount "/usr/src", read_only: true`, `mount "/data/web", at: "/var/db"`.
    def mount(from : String | Path, at : String | Path? = nil, *, read_only : Bool = false) : self
      mount(Mount::Spec.nullfs(from, at || from, read_only: read_only))
    end

    # :ditto:
    def mount(from : String | Path, at : String | Path? = nil, *, read_only : Bool = false, &) : self
      spec = Mount::Spec.nullfs(from, at || from, read_only: read_only)
      with spec yield spec
      mount(spec)
    end

    # Mounts any `Mount::Spec`; its path is taken inside the jail.
    #
    # The path must not contain a `..` component or a NUL byte: it is joined to
    # the jail's `path` and handed to nmount(2), which follows `..`, so
    # `at: "/../../etc"` would mount over the host's `/etc`. `ArgumentError`
    # otherwise.
    def mount(spec : Mount::Spec) : self
      Spec.check_mount_path!(spec.path)
      @mounts << spec
      self
    end

    # :nodoc:
    def self.check_mount_path!(path : String) : String
      if path.empty? || path.byte_index(0_u8) || path.split('/').includes?("..")
        raise ArgumentError.new("mount path must not be empty or contain NUL or '..': #{path.inspect}")
      end
      path
    end

    # Runs *block* with the host path of each mount right before it is
    # mounted (and before the jail exists). Use it to verify or create the
    # mount point at the last moment (`OCI::Runtime` walks it with
    # descriptors and refuses symlinks). An exception aborts `create`, which
    # unmounts what was mounted so far.
    def before_mount(&block : String ->) : self
      @before_mount = block
      self
    end

    # Mounts a tmpfs(5) inside the jail (see `Mount::Spec.tmpfs`).
    def mount_tmpfs(at : String | Path = "/tmp", *, size : Int | String? = nil, mode : Int? = 0o1777,
                    uid : Int? = nil, gid : Int? = nil, inodes : Int? = nil) : self
      mount(Mount::Spec.tmpfs(at, size: size, mode: mode, uid: uid, gid: gid, inodes: inodes))
    end

    # Mounts devfs(5) inside the jail, filtered by devfs ruleset `ruleset`.
    # Without one it uses the ruleset of `devfs_rules`, else the
    # `devfs_ruleset` parameter, else 4 (`devfsrules_jail`), like jail(8)'s
    # `mount.devfs`. `ruleset: 0` mounts it unfiltered.
    def mount_devfs(at : String | Path = "/dev", *, ruleset : Int? = nil) : self
      @devfs_default_mounts << @mounts.size if ruleset.nil?
      mount(Mount::Spec.devfs(at, ruleset: ruleset.try { |number| number.zero? ? nil : number }))
    end

    # --- CPUs ----------------------------------------------------------------

    # Bounds the jail to `cpus` (cpuset(1) `-j`), set right after it is
    # created, before anything runs in it: `cpus "0-3"`, `cpus 2..3`,
    # `cpus [0, 2]`. Its memory domain policy too, with `domains:`.
    def cpus(cpus : Cpuset::CPUs, *, domains : Cpuset::CPUs? = nil,
             policy : Cpuset::Policy = Cpuset::Policy::RoundRobin) : self
      @cpus = Cpuset.list(cpus)
      @domains = domains.try { |list| {Cpuset.list(list), policy} }
      self
    end

    # The CPUs declared with `cpus`, if any.
    def cpu_list : Array(Int32)?
      @cpus
    end

    # Applies `cpus` to the new jail; removes the jail if the kernel refuses.
    private def apply_cpus(handle : Handle) : Nil
      return unless cpus = @cpus
      target = Cpuset.jail(handle.jid)
      target.pin(cpus)
      @domains.try { |(list, policy)| target.set_domains(list, policy) }
    rescue ex
      handle.remove rescue nil
      raise ex
    end

    # --- devfs rules ---------------------------------------------------------

    # Declares the devfs ruleset of the jail (see `FreeBSD::Devfs::Rules`):
    # defined before the jail is created (as `number`, or the first free
    # number from 1000 on), set as its `devfs_ruleset`, used by
    # `mount_devfs`, and deleted again by `Jail.with` / `#teardown`.
    #
    # ```
    # devfs_rules do
    #   include_ruleset 4 # devfsrules_jail
    #   unhide "pf", "bpf*"
    # end
    # ```
    def devfs_rules(number : Int? = nil, &) : self
      rules = Devfs::Rules.new
      with rules yield rules
      @devfs_rules.concat(rules.entries)
      if number
        @devfs_number = number.to_i32
        @devfs_number_given = true
      end
      self
    end

    # The devfs ruleset number `devfs_rules` uses: the one given, or the one
    # picked when the jail was created (nil before that).
    def devfs_rules_number : Int32?
      @devfs_number
    end

    private def define_devfs_rules : Devfs::Ruleset?
      return if @devfs_rules.empty?
      number = @devfs_number ||= Devfs.free_number.to_i32
      set = Devfs.ruleset(number)
      set.replace(@devfs_rules)
      set("devfs_ruleset", number.to_s)
      set
    end

    private def default_devfs_ruleset : Int32
      if !@devfs_rules.empty? && (number = @devfs_number)
        return number
      end
      self["devfs_ruleset"].try(&.to_i?) || 4
    end

    # Mounts procfs(5) inside the jail.
    def mount_procfs(at : String | Path = "/proc") : self
      mount(Mount::Spec.procfs(at))
    end

    # Mounts fdescfs(5) inside the jail.
    def mount_fdescfs(at : String | Path = "/dev/fd") : self
      mount(Mount::Spec.fdescfs(at))
    end

    # The mounts with their paths on the host, below the jail's `path`.
    def host_mounts : Array(Mount::Spec)
      return [] of Mount::Spec if @mounts.empty?
      root = self["path"] || raise ArgumentError.new("a jail with mounts needs a path")
      @mounts.map_with_index do |spec, index|
        Spec.check_mount_path!(spec.path)
        host = spec.relocate(Path[root].join(spec.path.lchop('/')).to_s)
        host.option("ruleset", default_devfs_ruleset) if @devfs_default_mounts.includes?(index)
        host
      end
    end

    # Unmounts this spec's filesystems (innermost first), skipping those that
    # are not mounted. `Jail.with` does this itself; call it after removing a
    # persistent jail created from the spec.
    def unmount : Nil
      host_mounts.reverse_each do |spec|
        next unless Mount.mounted?(spec.path)
        Mount.unmount(spec.path, busy_timeout: 2.seconds)
      end
    end

    # Mounts every filesystem in order; on failure unmounts the ones already
    # mounted and raises.
    private def mount_all : Array(Mount::Spec)
      done = [] of Mount::Spec
      host_mounts.each do |spec|
        @before_mount.try &.call(spec.path)
        spec.mount
        done << spec
      end
      done
    rescue ex
      done.try &.reverse_each { |spec| Mount.unmount(spec.path, busy_timeout: 2.seconds) rescue nil }
      raise ex
    end

    # --- vnet networking ------------------------------------------------------

    # Moves `interface` (a name or `FreeBSD::Net::Interface`, typically one
    # side of an epair) into the jail's vnet right after it is created and
    # applies the block's settings there (see `FreeBSD::Net::Spec`). Implies
    # `vnet`. When the jail is removed, the interface returns to the host.
    #
    # ```
    # host_side, jail_side = FreeBSD::Net.epair
    # host_side.update { address "192.0.2.1/24"; up }
    # FreeBSD::Jail.create "web" do
    #   path "/jails/web"
    #   loopback
    #   vnet_interface jail_side do
    #     address "192.0.2.2/24"
    #     up
    #   end
    #   default_route "192.0.2.1"
    # end
    # ```
    def vnet_interface(interface : String | Net::Interface, &) : self
      spec = Net::Spec.new
      with spec yield spec
      @vnet_interfaces << {interface.to_s, spec}
      self
    end

    # :ditto:
    def vnet_interface(interface : String | Net::Interface) : self
      vnet_interface(interface) { }
    end

    # Brings up the jail's lo0 with 127.0.0.1/8 and ::1/128 (a new vnet
    # starts with lo0 down). Implies `vnet`.
    def loopback(value : Bool = true) : self
      @loopback = value
      self
    end

    # Adds a route inside the jail's vnet (see `FreeBSD::Net::Routes`),
    # after its interfaces are set up: `route "10.0.0.0/8", via:
    # "192.0.2.254"`, `route "198.51.100.0/24", interface: "epair0b"`.
    # Implies `vnet`.
    def route(destination : String, via : String? = nil, *, interface : String | Net::Interface? = nil,
              fib : Int? = nil, mtu : Int? = nil) : self
      @routes.route(destination, via, interface: interface, fib: fib, mtu: mtu)
      self
    end

    # The default route inside the jail's vnet (`defaultrouter` in rc.conf),
    # IPv6 when the gateway is. Implies `vnet`.
    def default_route(gateway : String, *, interface : String | Net::Interface? = nil, fib : Int? = nil) : self
      @routes.default(gateway, interface: interface, fib: fib)
      self
    end

    # Declares routes inside the jail's vnet with the `FreeBSD::Net::Routes`
    # DSL (`default`, `route`, `blackhole`, `reject`). Implies `vnet`.
    def routes(&) : self
      with @routes yield @routes
      self
    end

    # The interfaces declared with `vnet_interface`, by name.
    def vnet_interfaces : Array(String)
      @vnet_interfaces.map(&.[0])
    end

    # The routes declared with `route`, `default_route` and `routes`.
    def route_entries : Array(Net::Routes::Entry)
      @routes.entries
    end

    private def vnet_setup? : Bool
      @loopback || !@vnet_interfaces.empty? || !@routes.empty?
    end

    # The parameters to create the jail with: `vnet` is added when the
    # spec configures the jail's network stack.
    private def creation_params : Array({String, String?})
      pairs = @params.dup
      if vnet_setup? && !has_key?("vnet")
        pairs << {"vnet", Jail.param_value(Sys::New)}
      end
      pairs
    end

    # Moves the interfaces in and configures lo0, the interfaces and the
    # routes inside the new jail's vnet; removes the jail if that fails.
    private def apply_vnet(handle : Handle) : Nil
      return unless vnet_setup?
      @vnet_interfaces.each { |(name, _)| Net.interface(name).move_to(handle.jid) }
      Net.in_vnet(handle.jid) do
        if @loopback
          Net.interface("lo0").update do
            address "127.0.0.1/8"
            address "::1/128" unless Net.interface("lo0").addresses.any? { |ip| ip.inet6? && ip.ip == "::1" }
            up
          end
        end
        @vnet_interfaces.each { |(name, spec)| spec.apply(Net.interface(name)) }
        @routes.apply
      end
    rescue ex
      handle.remove rescue nil
      raise ex
    end

    # --- rctl resource limits ------------------------------------------------

    # Adds an rctl(8) limit for this jail (see `FreeBSD::Rctl::Limits`):
    # `limit :memoryuse, "512m"`, `limit :readbps, "10m", action: :throttle`.
    def limit(resource : Rctl::Resource, amount : Int | String | Time::Span,
              action : Rctl::Action | Symbol | Signal = Rctl::Action::DENY,
              per : Rctl::Subject::Kind? = nil) : self
      @limits << Rctl::Limit.new(resource, Rctl.amount(amount), Rctl::Action.from(action), per)
      self
    end

    # Adds the rctl(8) limits declared in the block (see
    # `FreeBSD::Rctl::Limits`).
    def limits(&) : self
      limits = Rctl::Limits.new
      with limits yield limits
      @limits.concat(limits.entries)
      self
    end

    # The rctl rules of this spec for jail `name`.
    def rules_for(name : String) : Array(Rctl::Rule)
      subject = Rctl.jail(name)
      @limits.map(&.for(subject))
    end

    private def add_limits : Array(Rctl::Rule)
      return [] of Rctl::Rule if @limits.empty?
      name = self["name"] || raise ArgumentError.new("a jail with rctl limits needs a name")
      Rctl.add(rules_for(name))
    end

    private def remove_limits : Nil
      return if @limits.empty?
      return unless name = self["name"]
      rules_for(name).each { |rule| Rctl.remove(rule) rescue nil }
    end

    private def set(name : String, value : String?) : self
      @params.reject! { |key, _| key == name }
      @params << {name, value}
      self
    end

    private def allow_name(permission : Symbol | String) : String
      perm = permission.to_s
      perm = "mount.#{perm.lchop("mount_")}" if permission.is_a?(Symbol) && perm.starts_with?("mount_")
      "allow.#{perm}"
    end
  end

  # Builds a `Spec` with the DSL, without creating anything. Useful to keep a
  # configuration around, inspect it, or create the jail later.
  def self.spec(name : String? = nil, &) : Spec
    spec = Spec.new(name)
    with spec yield spec
    spec
  end

  # Creates jail `name` from the DSL (see `Spec`) and returns its handle.
  # The jail is persistent unless the block says `persist false`. With
  # `descriptor: true` the handle holds a jail descriptor; with
  # `owning: true` the jail is removed when the handle is closed.
  def self.create(name : String, *, descriptor : Bool = false, owning : Bool = false,
                  &) : Handle
    spec = Spec.new(name)
    with spec yield spec
    spec.create(descriptor: descriptor, owning: owning)
  end

  # Creates an ephemeral jail tied to an owning descriptor, yields its handle
  # and removes the jail (killing its processes) when the block ends.
  #
  # ```
  # spec = FreeBSD::Jail.spec("build") { path "/jails/build"; ip4 :disable }
  # FreeBSD::Jail.with(spec) do |jail|
  #   jail.run("make", ["-C", "/src"], output: STDOUT)
  # end # the jail is gone here
  # ```
  def self.with(spec : Spec, & : Handle -> T) : T forall T
    spec.with { |handle| yield handle }
  end

  # :ditto:
  def self.with(params : Hash | NamedTuple, & : Handle -> T) : T forall T
    handle = create_pairs(normalize(params), true)
    begin
      yield handle
    ensure
      handle.close
    end
  end

  # Updates jail `name` with the DSL (see `Spec`).
  def self.update(name : String, &) : Nil
    spec = Spec.new
    with spec yield spec
    find!(name).update(spec)
  end
end
