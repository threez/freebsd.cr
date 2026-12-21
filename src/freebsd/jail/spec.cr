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
      undo = [] of Proc(Nil)
      begin
        prepare(undo)
        handle = Jail.create_pairs(creation_params, descriptor || owning ? owning : nil)
        configure(handle)
        handle
      rescue ex
        undo.reverse_each { |action| action.call rescue nil }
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
      release
    end

    # Hooks the opt-in feature files (`freebsd/jail/mount`, `/devfs`,
    # `/cpuset`, `/net`, `/rctl`) extend with `previous_def`: what to set
    # up before the jail exists (pushing the matching undo), what to apply
    # to the new jail, what teardown releases, and whether an update
    # carries more than parameters. Without those files they do nothing.
    private def prepare(undo : Array(Proc(Nil))) : Nil
    end

    private def configure(handle : Handle) : Nil
    end

    private def release : Nil
    end

    # :nodoc:
    def extras? : Bool
      false
    end

    # :nodoc:
    def update_extras(handle : Handle) : Nil
    end

    private def creation_params : Array({String, String?})
      @params.dup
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
