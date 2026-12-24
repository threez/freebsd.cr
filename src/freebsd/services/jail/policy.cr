require "./api"

module FreeBSD::Services::Jail
  # What the service allows: the jail name pattern, where a jail's root is,
  # the host name pattern, the epair ownership rule, bounds for CPUs, memory,
  # processes and the number of jails, and the allow-list of extra jail
  # parameters. Pure checks, no I/O (the root directory and the epair live in
  # the `Server`). The default `Policy.new` has no root and denies everything.
  class Policy
    # Parameters the service sets itself; none of them can be listed as
    # allowed or be sent by a client.
    RESERVED = %w[name path persist nopersist vnet host.hostname devfs_ruleset enforce_statfs
      jid desc parent dying cpuset.id osreldate osrelease]

    SIZE_UNITS = {'K' => 1_u64 << 10, 'M' => 1_u64 << 20, 'G' => 1_u64 << 30, 'T' => 1_u64 << 40}
    EPAIR_B    = /\Aepair[0-9]+b\z/
    PARAM_NAME = /\A[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*\z/
    CPU_LIST   = /\A[0-9]+(-[0-9]+)?(,[0-9]+(-[0-9]+)?)*\z/
    MAX_PARAMS = 32

    # A request that passed the policy, in the shape the server uses.
    record Checked, name : String, root : String, hostname : String, interface : String?,
      cpus : Array(Int32)?, memory : UInt64, processes : Int32, params : Array({String, String})

    getter name : Regex
    getter root : Proc(String, String)?
    getter hostname : Regex
    getter owner : String
    getter interface_description_prefix : String
    getter cpus : Array(Int32)
    getter memory_max : UInt64
    getter processes_max : Int32
    getter max_jails : Int32
    getter params : Hash(String, Regex)
    getter devfs_ruleset : Int32
    getter enforce_statfs : Int32
    getter start_timeout : Time::Span
    getter shutdown_timeout : Time::Span

    # *name*: the pattern jail names must match entirely (letters, digits,
    # `-` and `_`: the name is also an rctl subject). *root*: the jail's root
    # directory (`Policy.below("/usr/local/jails")` gives `<prefix>/<name>`;
    # the client never names a path). *hostname*: the host name pattern.
    # *owner*: the value of `meta.owner` the service puts on its jails; only
    # jails that carry it are looked after or adopted. *interface_description_prefix*:
    # an epair b side must be described `"#{prefix}#{name}"` (what
    # `Services::Switch` sets). *cpus*: the CPUs a jail may be pinned to,
    # *memory_max* (a size string), *processes_max* and *max_jails* the
    # bounds. *params*: extra jail parameters a client may set, each with the
    # pattern its value must match entirely (`{"allow.mlock" => /true|false/}`).
    # *devfs_ruleset* and *enforce_statfs* are fixed for every jail.
    def initialize(@name : Regex = /\A\z/, @root : Proc(String, String)? = nil, @hostname : Regex = /\A\z/,
                   @owner : String = "", @interface_description_prefix : String = "",
                   @cpus : Array(Int32) = [] of Int32, memory_max : String = "128M", @processes_max : Int32 = 0,
                   @max_jails : Int32 = 0, @params : Hash(String, Regex) = {} of String => Regex,
                   @devfs_ruleset : Int32 = 4, @enforce_statfs : Int32 = 2,
                   @start_timeout : Time::Span = 5.minutes, @shutdown_timeout : Time::Span = 60.seconds)
      @memory_max = Policy.parse_size?(memory_max) || raise ArgumentError.new("invalid memory_max #{memory_max.inspect}")
      raise ArgumentError.new("invalid owner #{@owner.inspect}") unless @owner.empty? || @owner.matches?(/\A[A-Za-z0-9_.\-]{1,64}\z/)
      raise ArgumentError.new("negative processes_max") if @processes_max < 0
      raise ArgumentError.new("negative max_jails") if @max_jails < 0
      raise ArgumentError.new("negative cpu") if @cpus.any?(&.<(0))
      raise ArgumentError.new("enforce_statfs must be 0..2") unless 0 <= @enforce_statfs <= 2
      @params.each_key do |key|
        raise ArgumentError.new("invalid parameter name #{key.inspect}") unless PARAM_NAME.matches?(key)
        raise ArgumentError.new("#{key} is set by the service") if RESERVED.includes?(key) || key.starts_with?("meta") || key.starts_with?("env")
      end
    end

    # The root of a jail: `<prefix>/<name>`.
    def self.below(prefix : String) : Proc(String, String)
      raise ArgumentError.new("the prefix must be an absolute path") unless prefix.starts_with?('/')
      ->(name : String) { File.join(prefix, name) }
    end

    # `"2G"`, `"512M"`, `"1024"` (bytes) as bytes; nil for anything else.
    def self.parse_size?(text : String) : UInt64?
      match = /\A([1-9][0-9]{0,15})([KMGTkmgt]?)(?:[iI]?[bB])?\z/.match(text) || return
      value = match[1].to_u64? || return
      unit = match[2].empty? ? 1_u64 : SIZE_UNITS[match[2][0].upcase]
      return if value > UInt64::MAX // unit
      value * unit
    end

    # A cpu list (`"0-1,4"`) as sorted, unique cpu numbers; nil when it is
    # malformed.
    def self.parse_cpus?(text : String) : Array(Int32)?
      return unless CPU_LIST.matches?(text) && text.bytesize <= 64
      list = [] of Int32
      text.split(',') do |part|
        low, _, high = part.partition('-')
        first = low.to_i? || return
        last = high.empty? ? first : (high.to_i? || return)
        return if last < first || last - first > 1024
        (first..last).each { |cpu| list << cpu }
      end
      list.uniq!
      list.sort!
    end

    def configured? : Bool
      !@root.nil? && !@owner.empty? && @max_jails > 0
    end

    # Raises `Invalid` unless the policy is configured.
    def configured! : Nil
      raise Api::Invalid.new(reason: "the jail service is not configured") unless configured?
    end

    def name!(value : String) : String
      match = @name.match(value)
      if value.empty? || value.bytesize > 64 || match.nil? || match.begin != 0 || match.end != value.size
        raise Api::Invalid.new(reason: "invalid jail name")
      end
      value
    end

    def name?(value : String) : Bool
      name!(value)
      true
    rescue Api::Invalid
      false
    end

    # The root of jail *name*.
    def root_of(name : String) : String
      (@root || raise Api::Invalid.new(reason: "the jail service is not configured")).call(name)
    end

    # The description the b side of *name*'s epair must carry.
    def description(name : String) : String
      "#{@interface_description_prefix}#{name}"
    end

    # The request, checked. The root directory and the epair are checked by
    # the `Server`.
    def check!(config : Config) : Checked
      configured!
      name = name!(config.name)
      hostname = config.hostname
      match = @hostname.match(hostname)
      if hostname.empty? || hostname.bytesize > 255 || match.nil? || match.begin != 0 || match.end != hostname.size
        raise Api::Invalid.new(reason: "invalid host name")
      end
      Checked.new(name, root_of(name), hostname, interface(config.interface), cpus(config.cpus),
        memory(config.memory), processes(config.processes), extra(config.params))
    end

    private def interface(value : String) : String?
      return if value.empty?
      raise Api::Invalid.new(reason: "invalid interface name") unless EPAIR_B.matches?(value) && value.bytesize <= 15
      value
    end

    private def cpus(value : String) : Array(Int32)?
      return if value.empty?
      list = Policy.parse_cpus?(value) || raise Api::Invalid.new(reason: "invalid cpu list")
      raise Api::Invalid.new(reason: "cpus not allowed") unless list.all? { |cpu| @cpus.includes?(cpu) }
      list
    end

    private def memory(value : String) : UInt64
      return @memory_max if value.empty?
      bytes = Policy.parse_size?(value) || raise Api::Invalid.new(reason: "invalid memory size")
      raise Api::Invalid.new(reason: "memory above #{@memory_max} bytes") if bytes > @memory_max
      bytes
    end

    private def processes(value : Int32) : Int32
      return @processes_max if value == 0
      raise Api::Invalid.new(reason: "processes out of range (1..#{@processes_max})") unless 1 <= value <= @processes_max
      value
    end

    private def extra(entries : Array(String)) : Array({String, String})
      raise Api::Invalid.new(reason: "too many parameters (limit #{MAX_PARAMS})") if entries.size > MAX_PARAMS
      seen = Set(String).new
      entries.map do |entry|
        key, separator, value = entry.partition('=')
        raise Api::Invalid.new(reason: "parameter without a value") if separator.empty?
        pattern = @params[key]? || raise Api::Invalid.new(reason: "parameter not allowed")
        match = pattern.match(value)
        if value.bytesize > 256 || value.includes?('\0') || match.nil? || match.begin != 0 || match.end != value.size
          raise Api::Invalid.new(reason: "invalid value for #{key}")
        end
        raise Api::Invalid.new(reason: "parameter given twice") unless seen.add?(key)
        {key, value}
      end
    end
  end
end
