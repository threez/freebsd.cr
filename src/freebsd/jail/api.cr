module FreeBSD::Jail
  # Parameters that cannot be queried as part of a whole-jail dump.
  PSEUDO_PARAMS = {"lastjid", "desc"}

  # Every jail parameter the running kernel knows, with its type
  # (`jailparam_all(3)`; the same list `jls -n` prints).
  def self.params : Array(ParamInfo)
    {% if flag?(:freebsd) %}
      ptr = Pointer(LibJail::Jailparam).null
      count = LibJail.jailparam_all(pointerof(ptr))
      raise Error.from_libjail("jailparam_all", Errno.value) if count < 0
      begin
        Array(ParamInfo).new(count) { |i| ParamInfo.from(ptr[i]) }
      ensure
        LibJail.jailparam_free(ptr, count.to_u32)
        LibC.free(ptr.as(Void*))
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Type information for one parameter. Accepts the same spellings as
  # `jail(8)`: `"persist"`, `"nopersist"`, `"allow.noraw_sockets"`, `"meta.key"`.
  # Raises `UnknownParamError` if the kernel does not know `name`.
  def self.describe(name : String) : ParamInfo
    ParamList.open do |list|
      list.info(list.add(name))
    end
  end

  # The jail named `name`, or nil.
  def self.find(name : String, dying : Bool = false) : Handle?
    lookup("name", name, dying)
  end

  # The jail with id `jid`, or nil.
  def self.find(jid : Int, dying : Bool = false) : Handle?
    lookup("jid", jid.to_s, dying)
  end

  # Like `find`, but raises `NotFoundError` when there is no such jail.
  def self.find!(key : String | Int, dying : Bool = false) : Handle
    find(key, dying) || raise NotFoundError.new("jail_get", "jail_get: jail #{key.inspect} not found", Errno::ENOENT)
  end

  # All jails visible to this process (direct and nested children), ordered
  # by jid. With `dying: true`, jails that are being torn down are included.
  def self.all(dying : Bool = false) : Array(Handle)
    flags = dying ? Flags::Dying : Flags::None
    handles = [] of Handle
    last = 0
    while jid = ParamList.open { |list| list.add("lastjid", last.to_s); list.get(flags) }
      handles << Handle.new(jid)
      last = jid
    end
    handles
  end

  # Low-level `jail_set(2)` through libjail: applies `params` (names as
  # `jail(8)` spells them, values converted by `param_value`) with `flags`
  # and returns the jid.
  #
  # ```
  # FreeBSD::Jail.set({"name" => "web", "path" => "/jails/web", "persist" => true}, :create)
  # ```
  def self.set(params : Hash | NamedTuple, flags : Flags) : Int32
    pairs = normalize(params)
    ParamList.open do |list|
      pairs.each { |name, value| list.add(name, value) }
      list.set(flags)
    end
  end

  # Creates a jail and returns its handle. The jail is persistent (it stays
  # around without processes) unless `persist`/`nopersist` is given.
  #
  # ```
  # web = FreeBSD::Jail.create({
  #   "name"          => "web",
  #   "path"          => "/jails/web",
  #   "host.hostname" => "web.example.org",
  #   "ip4.addr"      => ["192.0.2.10"],
  # })
  # ```
  def self.create(params : Hash | NamedTuple) : Handle
    pairs = normalize(params)
    unless pairs.any? { |name, _| name.in?("persist", "nopersist") }
      pairs << {"persist", "true"}
    end
    ParamList.open do |list|
      pairs.each { |name, value| list.add(name, value) }
      Handle.new(list.set(Flags::Create))
    end
  end

  # :ditto:
  def self.create(**params) : Handle
    create(params)
  end

  # Removes the jail `jid`, killing all of its processes (`jail_remove(2)`).
  def self.remove(jid : Int) : Nil
    {% if flag?(:freebsd) %}
      if LibJail.jail_remove(jid.to_i32) != 0
        errno = Errno.value
        # The kernel reports a missing jid as EINVAL.
        raise NotFoundError.new("jail_remove", "jail_remove: jail #{jid} not found", errno) if errno.einval?
        raise Error.from_errno("jail_remove", errno)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Reads `names` of the jail selected by `key` = `value`; nil if no such
  # jail. Values are strings in `jail(8)` syntax (lists comma-separated).
  # :nodoc:
  def self.query(key : String, value : String, names : Enumerable(String),
                 dying : Bool = false) : Hash(String, String)?
    ParamList.open do |list|
      list.add(key, value)
      indexes = names.to_a.uniq.reject(key).map { |name| list.add(name) }
      return unless list.get(dying ? Flags::Dying : Flags::None)
      result = {key => value}
      indexes.each do |index|
        if exported = list.export(index)
          result[list.name(index)] = exported
        end
      end
      result
    end
  end

  private def self.lookup(key : String, value : String, dying : Bool) : Handle?
    ParamList.open do |list|
      list.add(key, value)
      jid = list.get(dying ? Flags::Dying : Flags::None)
      jid ? Handle.new(jid) : nil
    end
  end
end
