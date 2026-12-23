module FreeBSD::PF
  # pf's debug level (`pfctl -x`).
  enum DebugLevel : UInt32
    None   = 0
    Urgent = 1
    Misc   = 2
    Noisy  = 3
  end

  # The state of pf (`pfctl -s info`).
  record Status,
    running : Bool,
    # when pf was enabled (or disabled)
    since : Time,
    debug : DebugLevel,
    hostid : UInt32,
    # number of states, as last counted by pf's purge thread (refreshed every
    # few seconds; `PF.states.size` is exact)
    states : UInt64,
    source_nodes : UInt64,
    # interface whose statistics are collected (`set loginterface`), if any
    interface : String?,
    # checksum of the loaded rule set (hex)
    checksum : String,
    # why packets matched or were dropped ("match", "bad-offset", …)
    counters : Hash(String, UInt64),
    # limits reached ("max states per rule", "max-src-conn", …)
    limit_counters : Hash(String, UInt64),
    # state table operations ("searches", "inserts", "removals")
    state_counters : Hash(String, UInt64),
    # source node operations
    source_node_counters : Hash(String, UInt64) do
    # Seconds since `since`.
    def uptime : Time::Span
      Time.utc - since
    end
  end

  # The status of pf: running or not, counters, number of states.
  def self.status : Status # ameba:disable Metrics/CyclomaticComplexity
    input = NVList::Builder.new
    begin
      nv_ioctl("DIOCGETSTATUSNV", IOC::DIOCGETSTATUSNV, input) do |reply|
        counters = ->(key : String) do
          hash = {} of String => UInt64
          if group = reply.read_nvlist?(key)
            names = group.read_string_array?("names") || [] of String
            values = group.read_number_array?("counters") || [] of UInt64
            names.each_with_index { |name, index| hash[name] = values[index]? || 0_u64 }
          end
          hash
        end
        ifname = reply.read_string?("ifname") || ""
        Status.new(
          running: reply.read_bool?("running") || false,
          since: Time.unix((reply.read_number?("since") || 0_u64).to_i64),
          debug: DebugLevel.from_value?((reply.read_number?("debug") || 0_u64).to_u32) || DebugLevel::None,
          hostid: (reply.read_number?("hostid") || 0_u64).to_u32!,
          states: reply.read_number?("states") || 0_u64,
          source_nodes: reply.read_number?("src_nodes") || 0_u64,
          interface: ifname.empty? ? nil : ifname,
          checksum: (reply.read_binary?("chksum") || Bytes.empty).hexstring,
          counters: counters.call("counters"),
          limit_counters: counters.call("lcounters"),
          state_counters: counters.call("fcounters"),
          source_node_counters: counters.call("scounters"))
      end
    ensure
      input.close
    end
  end

  # True when pf is enabled.
  def self.running? : Bool
    status.running
  end

  # Enables pf (`pfctl -e`). Returns false if it was already running.
  def self.enable : Bool
    ioctl("DIOCSTART", IOC::DIOCSTART, nil, {Errno::EEXIST}).nil?
  end

  # Disables pf (`pfctl -d`). Returns false if it was not running.
  def self.disable : Bool
    ioctl("DIOCSTOP", IOC::DIOCSTOP, nil, {Errno::ENOENT}).nil?
  end

  # Resets the status counters (`pfctl -F info`).
  def self.clear_status : Nil
    ioctl("DIOCCLRSTATUS", IOC::DIOCCLRSTATUS, nil)
  end

  # Collects statistics for this interface (`set loginterface`); `nil`
  # stops it.
  def self.status_interface=(name : String?) : String?
    request = LibPF::PfiocIf.new
    copy_name(request.ifname.to_unsafe, LibPF::IFNAMSIZ, name || "", "interface")
    ioctl("DIOCSETSTATUSIF", IOC::DIOCSETSTATUSIF, pointerof(request))
    name
  end

  # Sets the debug level (`pfctl -x`).
  def self.debug=(level : DebugLevel | Symbol) : DebugLevel
    level = DebugLevel.parse(level.to_s) if level.is_a?(Symbol)
    value = level.value
    ioctl("DIOCSETDEBUG", IOC::DIOCSETDEBUG, pointerof(value))
    level
  end

  # Turns fragment reassembly on or off (`set reassemble yes|no`). With it
  # on, pf collects the fragments of a packet before it filters and
  # translates, so NAT sees the ports or ICMP id that only the first
  # fragment carries. `no_df` also reassembles packets that have the
  # don't-fragment bit set (`set reassemble yes no-df`). The setting is
  # global and lasts until the next rule set load that says otherwise.
  def self.set_reassemble(enabled : Bool, *, no_df : Bool = false) : Nil
    value = 0_u32
    if enabled
      value |= K::PF_REASS_ENABLED
      value |= K::PF_REASS_NODF if no_df
    end
    ioctl("DIOCSETREASS", IOC::DIOCSETREASS, pointerof(value))
  end

  # True while fragment reassembly is on (`set reassemble yes`).
  def self.reassemble? : Bool
    reassembly & K::PF_REASS_ENABLED != 0
  end

  # True while reassembly also takes packets with the don't-fragment bit
  # (`set reassemble yes no-df`).
  def self.reassemble_no_df? : Bool
    reassembly & K::PF_REASS_NODF != 0
  end

  private def self.reassembly : UInt32
    input = NVList::Builder.new
    begin
      nv_ioctl("DIOCGETSTATUSNV", IOC::DIOCGETSTATUSNV, input) do |reply|
        (reply.read_number?("reass") || 0_u64).to_u32!
      end
    ensure
      input.close
    end
  end

  # Sets the host id pfsync uses (`set hostid`); 0 picks a random one.
  def self.hostid=(id : UInt32) : UInt32
    value = id
    ioctl("DIOCSETHOSTID", IOC::DIOCSETHOSTID, pointerof(value))
    id
  end

  # The global state timeout `name` in seconds (`pfctl -s timeouts`), e.g.
  # `"tcp.established"`.
  def self.timeout(name : String | Symbol) : UInt32
    request = LibPF::PfiocTm.new
    request.timeout = Timeout.index(name)
    ioctl("DIOCGETTIMEOUT", IOC::DIOCGETTIMEOUT, pointerof(request))
    request.seconds.to_u32
  end

  # Every global state timeout, by name.
  def self.timeouts : Hash(String, UInt32)
    Timeout::NAMES.keys.reject(&.==("tcp.tsdiff")).to_h { |name| {name, timeout(name)} }
  end

  # Sets a global state timeout (`set timeout name seconds`); returns the
  # old value.
  def self.set_timeout(name : String | Symbol, seconds : Int) : UInt32
    request = LibPF::PfiocTm.new
    request.timeout = Timeout.index(name)
    request.seconds = seconds.to_i32
    ioctl("DIOCSETTIMEOUT", IOC::DIOCSETTIMEOUT, pointerof(request))
    request.seconds.to_u32
  end

  # Memory limits (`set limit`).
  LIMITS = {"states" => 0, "src-nodes" => 1, "frags" => 2, "table-entries" => 3, "anchors" => 4, "eth-anchors" => 5}

  private def self.limit_index(name : String | Symbol) : Int32
    text = name.to_s.gsub('_', '-')
    LIMITS[text]? || raise ArgumentError.new("unknown limit #{name.inspect} (one of #{LIMITS.keys.join(", ")})")
  end

  # The limit `name` (`"states"`, `"src-nodes"`, `"frags"`,
  # `"table-entries"`, `"anchors"`, `"eth-anchors"`).
  def self.limit(name : String | Symbol) : UInt32
    request = LibPF::PfiocLimit.new
    request.index = limit_index(name)
    ioctl("DIOCGETLIMIT", IOC::DIOCGETLIMIT, pointerof(request))
    request.limit
  end

  # Every limit, by name.
  def self.limits : Hash(String, UInt32)
    LIMITS.keys.to_h { |name| {name, limit(name)} }
  end

  # Sets a limit (`set limit states 100000`); returns the old value.
  # Raises `BusyError` when the new limit is below the current usage.
  def self.set_limit(name : String | Symbol, value : Int) : UInt32
    request = LibPF::PfiocLimit.new
    request.index = limit_index(name)
    request.limit = value.to_u32
    ioctl("DIOCSETLIMIT", IOC::DIOCSETLIMIT, pointerof(request))
    request.limit
  end

  # Removes all source tracking nodes (`pfctl -F Sources`).
  def self.clear_source_nodes : Nil
    ioctl("DIOCCLRSRCNODES", IOC::DIOCCLRSRCNODES, nil)
  end

  # An interface pf knows of (`pfctl -s Interfaces -v`).
  record Interface, name : String, skip : Bool, rule_references : UInt32, cleared_at : Time do
    def skip? : Bool
      skip
    end
  end

  # Interfaces and interface groups pf knows of; `filter` limits the list
  # to one interface or group.
  def self.interfaces(filter : String = "") : Array(Interface)
    capacity = 64
    round = 0
    loop do
      round += 1
      buffer = Slice(LibPF::PfiKif).new(capacity) { LibPF::PfiKif.new }
      request = LibPF::PfiocIface.new
      copy_name(request.name.to_unsafe, LibPF::IFNAMSIZ, filter, "interface")
      request.buffer = buffer.to_unsafe.as(Void*)
      request.esize = sizeof(LibPF::PfiKif)
      request.size = capacity
      ioctl("DIOCIGETIFACES", IOC::DIOCIGETIFACES, pointerof(request))
      if request.size > capacity
        capacity = grow_capacity("DIOCIGETIFACES", request.size, sizeof(LibPF::PfiKif), round)
        next
      end
      return buffer[0, request.size].map do |kif|
        Interface.new(read_name(kif.name.to_unsafe, LibPF::IFNAMSIZ), kif.flags & K::PFI_IFLAG_SKIP != 0,
          kif.rulerefs, Time.unix(kif.tzero.to_i64))
      end.to_a
    end
  end

  # Makes pf skip (or stop skipping) an interface or group (`set skip on`).
  def self.skip(interface : String, value : Bool = true) : Nil
    request = LibPF::PfiocIface.new
    copy_name(request.name.to_unsafe, LibPF::IFNAMSIZ, interface, "interface")
    request.flags = K::PFI_IFLAG_SKIP
    if value
      ioctl("DIOCSETIFFLAG", IOC::DIOCSETIFFLAG, pointerof(request))
    else
      ioctl("DIOCCLRIFFLAG", IOC::DIOCCLRIFFLAG, pointerof(request))
    end
  end
end
