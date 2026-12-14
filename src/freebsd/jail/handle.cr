module FreeBSD::Jail
  # A reference to a running jail, identified by its jid. Obtained from
  # `Jail.find`, `Jail.all` or `Jail.create`.
  #
  # A handle does not keep the jail alive: if the jail is removed, reads
  # raise `NotFoundError` and `#exists?` turns false.
  #
  # ```
  # web = FreeBSD::Jail.find!("web")
  # web.hostname             # => "web.example.org"
  # web["allow.raw_sockets"] # => "false"
  # web.update("host.hostname": "www.example.org")
  # web.remove
  # ```
  class Handle
    getter jid : Int32
    # The jail descriptor this handle operates through, if any (see
    # `Jail.open`, `Jail.create(..., descriptor: true)`).
    getter descriptor : Descriptor?

    def initialize(jid : Int, @descriptor : Descriptor? = nil)
      @jid = jid.to_i32
    end

    # True if closing this handle removes the jail.
    def owning? : Bool
      @descriptor.try(&.owning?) || false
    end

    # Closes the jail descriptor, if any. With an owning descriptor this
    # removes the jail. A handle without a descriptor is unaffected.
    def close : Nil
      @descriptor.try &.close
    end

    def_equals_and_hash @jid

    # Reads the given parameters. Values are strings in `jail(8)` syntax:
    # bools are `"true"`/`"false"`, jailsys values `"new"`/`"inherit"`/
    # `"disable"`, lists comma-separated. Raises `UnknownParamError` for
    # names the kernel does not know and `NotFoundError` if the jail is gone.
    def get(names : Enumerable(String)) : Hash(String, String)
      selected_query(names) ||
        raise NotFoundError.new("jail_get", "jail_get: jail #{@jid} not found", Errno::ENOENT)
    end

    # :ditto:
    def get(*names : String) : Hash(String, String)
      get(names)
    end

    # The value of one parameter (see `#get`).
    def [](name : String) : String
      get(name).fetch(name) { raise KeyError.new("jail parameter #{name} has no string value") }
    end

    # Every readable parameter of the jail (like `jls -n`), keyed by name.
    def to_h : Hash(String, String)
      names = Jail.params
        .reject { |info| info.name.in?(PSEUDO_PARAMS) || info.type.opaque? || info.type.node? }
        .map(&.name)
      get(names)
    end

    def name : String
      self["name"]
    end

    def path : String
      self["path"]
    end

    def hostname : String
      self["host.hostname"]
    end

    # jid of the parent jail (0 for the host).
    def parent : Int32
      self["parent"].to_i
    end

    def persist? : Bool
      self["persist"] == "true"
    end

    def dying? : Bool
      self["dying"] == "true"
    end

    # IPv4 addresses (empty when the jail has none or IPv4 is not compiled in).
    def ip4 : Array(String)
      list("ip4.addr")
    end

    # IPv6 addresses (empty when the jail has none or IPv6 is not compiled in).
    def ip6 : Array(String)
      list("ip6.addr")
    end

    # True while the jail exists (including while it is dying).
    def exists? : Bool
      !selected_query({"jid"}).nil?
    rescue NotFoundError
      false
    end

    # Changes parameters of the running jail (`JAIL_UPDATE`).
    #
    # ```
    # handle.update({"host.hostname" => "new.example.org", "securelevel" => 2})
    # handle.update("host.hostname": "new.example.org")
    # ```
    def update(params : Hash | NamedTuple) : Nil
      apply_update(Jail.normalize(params))
    end

    # Changes parameters with the DSL (see `Spec`).
    #
    # ```
    # handle.update { hostname "new.example.org"; securelevel 2 }
    # ```
    def update(&) : Nil
      spec = Spec.new
      with spec yield spec
      update(spec)
    end

    # Applies the parameters of `spec` (its name, if any, is ignored) and
    # adds its rctl limits.
    def update(spec : Spec) : Nil
      params = spec.params.reject { |name, _| name == "name" }
      apply_update(params) if !params.empty? || spec.limits.empty?
      Rctl.add(spec.rules_for(name)) unless spec.limits.empty?
    end

    # This jail as a cpuset target: `jail.cpuset.cpus`, `jail.cpuset.cpus =
    # "0-1"`. See `FreeBSD::Cpuset`.
    def cpuset : Cpuset::Target
      Cpuset.jail(@jid)
    end

    # The processes running in this jail (`ps -J`). See
    # `FreeBSD::Procstat`.
    def processes : Array(Procstat::Process)
      Procstat.processes(jail: @jid)
    end

    # Runs the block with every `FreeBSD::Net` call going to this vnet
    # jail's network stack: `jail.in_vnet { FreeBSD::Net.routes }`. See
    # `FreeBSD::Net::Vnet`.
    def in_vnet(& : -> T) : T forall T
      Net.in_vnet(@jid) { yield }
    end

    # This jail as an rctl subject: its resource usage (`rctl.usage`), its
    # rules (`rctl.rules`) and limits (`rctl.limit { ... }`, `rctl.unlimit`).
    # See `FreeBSD::Rctl`.
    def rctl : Rctl::Subject
      Rctl.jail(name)
    end

    # :ditto:
    def update(**params) : Nil
      update(params)
    end

    # Removes the jail, killing all of its processes (`jail_remove(2)`, or
    # `jail_remove_jd(2)` through the descriptor). Closes the descriptor.
    def remove : Nil
      if desc = @descriptor
        desc.check_open!
        {% if flag?(:freebsd) %}
          result = LibJail.jail_remove_jd(desc.fd)
          errno = Errno.value
          desc.close
          if result != 0
            raise NotFoundError.new("jail_remove_jd", "jail_remove_jd: jail #{@jid} not found", errno) if errno.enoent? || errno.einval?
            raise Error.from_errno("jail_remove_jd", errno)
          end
        {% else %}
          raise UnsupportedPlatformError.new
        {% end %}
      else
        Jail.remove(@jid)
      end
    end

    def to_s(io : IO) : Nil
      io << "#<FreeBSD::Jail::Handle jid=" << @jid
      io << " desc=" << @descriptor.try(&.fd) if @descriptor
      io << (owning? ? " owning" : "") << '>'
    end

    def inspect(io : IO) : Nil
      to_s(io)
    end

    private def selected_query(names : Enumerable(String)) : Hash(String, String)?
      if desc = @descriptor
        desc.check_open!
        Jail.query("desc", desc.fd.to_s, names, Flags::UseDesc | Flags::Dying)
      else
        Jail.query("jid", @jid.to_s, names, Flags::Dying)
      end
    end

    private def apply_update(pairs : Array({String, String?})) : Nil
      ParamList.open do |list|
        flags = Flags::Update
        if desc = @descriptor
          desc.check_open!
          list.add("desc", desc.fd.to_s)
          flags |= Flags::UseDesc
        else
          list.add("jid", @jid.to_s)
        end
        pairs.each { |name, value| list.add(name, value) unless name.in?("jid", "desc") }
        list.set(flags)
      end
    end

    private def list(name : String) : Array(String)
      value = get(name)[name]?
      return [] of String if value.nil? || value.empty?
      value.split(',')
    rescue UnknownParamError
      [] of String
    end
  end
end
