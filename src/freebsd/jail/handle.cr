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

    def initialize(jid : Int)
      @jid = jid.to_i32
    end

    def_equals_and_hash @jid

    # Reads the given parameters. Values are strings in `jail(8)` syntax:
    # bools are `"true"`/`"false"`, jailsys values `"new"`/`"inherit"`/
    # `"disable"`, lists comma-separated. Raises `UnknownParamError` for
    # names the kernel does not know and `NotFoundError` if the jail is gone.
    def get(names : Enumerable(String)) : Hash(String, String)
      Jail.query("jid", @jid.to_s, names, dying: true) ||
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
      !Jail.find(@jid, dying: true).nil?
    end

    # Changes parameters of the running jail (`JAIL_UPDATE`).
    #
    # ```
    # handle.update({"host.hostname" => "new.example.org", "securelevel" => 2})
    # handle.update("host.hostname": "new.example.org")
    # ```
    def update(params : Hash | NamedTuple) : Nil
      ParamList.open do |list|
        list.add("jid", @jid.to_s)
        Jail.normalize(params).each { |name, value| list.add(name, value) unless name == "jid" }
        list.set(Flags::Update)
      end
    end

    # :ditto:
    def update(**params) : Nil
      update(params)
    end

    # Removes the jail, killing all of its processes (`jail_remove(2)`).
    def remove : Nil
      Jail.remove(@jid)
    end

    def to_s(io : IO) : Nil
      io << "#<FreeBSD::Jail::Handle jid=" << @jid << '>'
    end

    def inspect(io : IO) : Nil
      to_s(io)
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
