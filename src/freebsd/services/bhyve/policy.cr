require "./api"
require "../../bhyve"
require "../../bhyve/rctl"

module FreeBSD::Services::Bhyve
  # What the service allows: the guest name pattern, where disks live, which
  # bridge and tap-ownership rule apply, limits on CPUs, memory, guests and
  # seed size, firmware and rctl. Pure checks and spec generation, no I/O
  # (the tap check needs the network and lives in the `Server`). The default
  # `Policy.new` has no disk source and denies everything.
  class Policy
    getter name : Regex
    getter disk : Proc(String, String)?
    getter bridge : String
    getter tap_description_prefix : String
    getter cpus : Range(Int32, Int32)
    getter memory_min : UInt64
    getter memory_max : UInt64
    getter max_guests : Int32
    getter max_seed : Int64
    getter seed_dir : String
    getter? uefi : Bool
    getter? yield_idle : Bool
    getter? rtc_utc : Bool
    getter? rctl : Bool
    getter shutdown_timeout : Time::Span
    getter lifecycle : Lifecycle

    # What happens to the guests when the service itself stops.
    enum Lifecycle
      # The guests end with the service: `Server` stops them at exit and a
      # restarted service stops those a killed one left behind.
      Tied
      # The guests keep running; a restarted service finds them again, and
      # supervises them (a reboot starts the guest again).
      Adopt
    end

    # True when guests that run at start are taken over.
    def adopt? : Bool
      @lifecycle.adopt?
    end

    SIZE_UNITS = {'K' => 1_u64 << 10, 'M' => 1_u64 << 20, 'G' => 1_u64 << 30, 'T' => 1_u64 << 40}
    MAC        = /\A([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\z/
    TAP        = /\Atap[0-9]+\z/
    GIB        = 1_u64 << 30

    # *name*: the pattern guest names must match entirely (the name ends in
    # device paths and is a VM name: keep it to letters, digits and `-`).
    # *disk*: the path of a guest's disk (`->(name) { "/dev/zvol/tank/vm/#{name}" }`);
    # `Policy.zvol("tank/vm")` builds that. *bridge* and *tap_description_prefix*:
    # a guest's tap must be a member of the bridge and carry the description
    # `"#{prefix}#{name}"` (what `Services::Switch` sets). *cpus* and the memory
    # range (*memory_min* .. *memory_max*, size strings). *max_seed*: the
    # largest seed image in bytes; *seed_dir*: a root-only directory for the
    # seed copies. *uefi*, *yield_idle* (`vmexit_on_hlt`/`pause`), *rtc_utc*.
    # *rctl*: limit the bhyve process (memoryuse = RAM + 1 GiB, nthr, openfiles,
    # pcpu = 100 per vCPU). *lifecycle*: `:adopt` (default) or `:tied`, see
    # `Lifecycle`; *adopt* is the older spelling (`true` is `:adopt`, `false` is
    # `:tied`).
    def initialize(@name : Regex = /\A\z/, @disk : Proc(String, String)? = nil, @bridge : String = "",
                   @tap_description_prefix : String = "", @cpus : Range(Int32, Int32) = 1..1,
                   memory_min : String = "128M", memory_max : String = "128M", @max_guests : Int32 = 0,
                   @max_seed : Int64 = 16_i64 << 20, @seed_dir : String = "", @uefi : Bool = true,
                   @yield_idle : Bool = true, @rtc_utc : Bool = true, @rctl : Bool = true,
                   @shutdown_timeout : Time::Span = 60.seconds, lifecycle : Lifecycle | Symbol = Lifecycle::Adopt, adopt : Bool? = nil)
      lifecycle = Lifecycle.parse(lifecycle.to_s) if lifecycle.is_a?(Symbol)
      @lifecycle = adopt.nil? ? lifecycle : (adopt ? Lifecycle::Adopt : Lifecycle::Tied)
      @memory_min = Policy.parse_size?(memory_min) || raise ArgumentError.new("invalid memory_min #{memory_min.inspect}")
      @memory_max = Policy.parse_size?(memory_max) || raise ArgumentError.new("invalid memory_max #{memory_max.inspect}")
      validate!
    end

    private def validate! : Nil
      raise ArgumentError.new("memory_min is larger than memory_max") if @memory_min > @memory_max
      raise ArgumentError.new("cpus must start at 1") if @cpus.begin < 1 || @cpus.end < @cpus.begin
      raise ArgumentError.new("negative max_guests") if @max_guests < 0
      raise ArgumentError.new("negative max_seed") if @max_seed < 0
      unless @bridge.empty? || @bridge.matches?(/\A[A-Za-z][A-Za-z0-9_]{0,14}\z/)
        raise ArgumentError.new("invalid bridge #{@bridge.inspect}")
      end
      raise ArgumentError.new("seed_dir must be an absolute path") unless @seed_dir.empty? || @seed_dir.starts_with?('/')
    end

    # The disk path of a guest on a zvol below *prefix*.
    def self.zvol(prefix : String) : Proc(String, String)
      ->(name : String) { "/dev/zvol/#{prefix}/#{name}" }
    end

    # `"2G"`, `"512M"`, `"1024"` (bytes) as bytes; nil for anything else.
    def self.parse_size?(text : String) : UInt64?
      match = /\A([1-9][0-9]{0,15})([KMGTkmgt]?)(?:[iI]?[bB])?\z/.match(text) || return
      value = match[1].to_u64? || return
      unit = match[2].empty? ? 1_u64 : SIZE_UNITS[match[2][0].upcase]
      return if value > UInt64::MAX // unit
      value * unit
    end

    def configured? : Bool
      !@disk.nil? && !@seed_dir.empty? && !@bridge.empty?
    end

    # Raises `Invalid` unless the policy is configured.
    def configured! : Nil
      raise Api::Invalid.new(reason: "the bhyve service is not configured") unless configured?
    end

    def name!(value : String) : String
      match = @name.match(value)
      if value.empty? || value.bytesize > 64 || match.nil? || match.begin != 0 || match.end != value.size
        raise Api::Invalid.new(reason: "invalid guest name")
      end
      value
    end

    # The description *name*'s tap must carry.
    def description(name : String) : String
      "#{@tap_description_prefix}#{name}"
    end

    # Where the service keeps a guest's machine (to start it again after a
    # restart of the service).
    def machine_path(name : String) : String
      File.join(@seed_dir, "#{name}.json")
    end

    def seed_path(name : String) : String
      File.join(@seed_dir, "#{name}.iso")
    end

    def console_path(name : String, side : Char) : String
      "/dev/nmdm-#{name}#{side}"
    end

    # The machine, checked: name, vCPUs, memory (bytes returned), MAC and
    # tap name. The tap's ownership is checked by the `Server`.
    def check!(machine : Machine) : UInt64
      configured!
      name!(machine.name)
      unless @cpus.includes?(machine.cpus)
        raise Api::Invalid.new(reason: "cpus out of range (#{@cpus.begin}..#{@cpus.end})")
      end
      bytes = Policy.parse_size?(machine.memory) || raise Api::Invalid.new(reason: "invalid memory size")
      unless @memory_min <= bytes <= @memory_max
        raise Api::Invalid.new(reason: "memory out of range (#{format(@memory_min)}..#{format(@memory_max)})")
      end
      raise Api::Invalid.new(reason: "invalid MAC address") unless MAC.matches?(machine.mac)
      raise Api::Invalid.new(reason: "a multicast MAC address cannot be a guest's") if machine.mac[1].to_i(16).odd?
      raise Api::Invalid.new(reason: "invalid tap name") unless TAP.matches?(machine.tap) && machine.tap.bytesize <= 15
      bytes
    end

    # The bhyve spec of *machine* (already checked), booting from the disk
    # and the seed image at *seed*.
    def spec(machine : Machine, bytes : UInt64, seed : String) : ::FreeBSD::Bhyve::Spec
      policy = self
      disk_path = (@disk || raise Api::Invalid.new(reason: "the bhyve service is not configured")).call(machine.name)
      spec = ::FreeBSD::Bhyve.spec(machine.name) do
        cpus machine.cpus
        memory bytes
        uefi if policy.uefi?
        disk disk_path
        cdrom seed
        network machine.tap, mac: machine.mac
        console policy.console_path(machine.name, 'A')
        vmexit_on_hlt if policy.yield_idle?
        vmexit_on_pause if policy.yield_idle?
        utc_clock if policy.rtc_utc?
        destroy_on_poweroff
      end
      if @rctl
        spec.limit :memoryuse, bytes + GIB
        spec.limit :nthr, machine.cpus.to_u64 + 64
        spec.limit :openfiles, 1024
        spec.limit :pcpu, 100_u64 * machine.cpus
      end
      spec
    end

    private def format(bytes : UInt64) : String
      bytes % GIB == 0 ? "#{bytes // GIB}G" : "#{bytes // (1_u64 << 20)}M"
    end
  end
end
