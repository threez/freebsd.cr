module FreeBSD::Bhyve
  # The UEFI firmware of the bhyve-firmware package.
  UEFI_FIRMWARE = "/usr/local/share/uefi-firmware/BHYVE_UEFI.fd"

  # The bhyve(8) program.
  BHYVE = "/usr/sbin/bhyve"

  # The bhyveload(8) program.
  BHYVELOAD = "/usr/sbin/bhyveload"

  # How bhyveload(8) loads a FreeBSD kernel before bhyve(8) runs it.
  record Bhyveload, disk : String?, console : String?, host_root : String?, environment : Array(String)

  # A declaration of a virtual machine: CPUs, memory, firmware and devices,
  # as bhyve_config(5) variables. Built by `Bhyve.spec` / `Bhyve.create`;
  # each directive records configuration, so a misspelled directive is a
  # compile error and a bad value raises `InvalidError` at once.
  #
  # PCI slots are assigned in order (0 is the host bridge, 31 the LPC bridge
  # with the serial ports), unless a directive is given `slot:`.
  class Spec
    getter name : String
    # bhyveload(8) settings, when the guest is a FreeBSD kernel loaded
    # without firmware.
    getter loader : Bhyveload? = nil
    # rctl(8) limits for the bhyve process (`limit` / `limits`).
    getter limits = [] of Rctl::Limit

    @globals = {} of String => String
    @devices = {} of Int32 => Hash(String, String)

    def initialize(@name : String)
      VM.check_name!(@name)
      @globals["name"] = @name
    end

    private def invalid(message : String) : NoReturn
      raise InvalidError.new("spec", "#{@name}: #{message}")
    end

    # --- machine -----------------------------------------------------------

    # Number of vCPUs.
    def cpus(count : Int) : Nil
      invalid("cpus must be 1..#{UInt16::MAX - 1}") unless 1 <= count < UInt16::MAX
      @globals["cpus"] = count.to_s
    end

    # vCPU topology; `cpus` defaults to sockets × cores × threads.
    def topology(sockets : Int = 1, cores : Int = 1, threads : Int = 1) : Nil
      @globals["sockets"] = sockets.to_s
      @globals["cores"] = cores.to_s
      @globals["threads"] = threads.to_s
      @globals["cpus"] ||= (sockets * cores * threads).to_s
    end

    # Guest memory: bytes or a size like `"2G"`, `"512M"` (expand_number(3)).
    def memory(size : String | Int) : Nil
      text = size.to_s
      invalid("bad memory size #{size.inspect}") unless text =~ /\A\d+[kKmMgGtT]?[bB]?\z/
      @globals["memory.size"] = text
    end

    # Adds an rctl(8) limit for the bhyve process, applied as soon as it
    # runs and gone when it exits (see `FreeBSD::Rctl`): `limit :pcpu, 200`
    # caps the guest at two host cores, `limit :writebps, "50m", action:
    # :throttle` its disk writes.
    def limit(resource : Rctl::Resource, amount : Int | String | Time::Span,
              action : Rctl::Action | Symbol | Signal = Rctl::Action::DENY,
              per : Rctl::Subject::Kind? = nil) : Nil
      @limits << Rctl::Limit.new(resource, Rctl.amount(amount), Rctl::Action.from(action), per)
    end

    # Adds the rctl(8) limits declared in the block (see
    # `FreeBSD::Rctl::Limits`).
    def limits(&) : Nil
      limits = Rctl::Limits.new
      with limits yield limits
      @limits.concat(limits.entries)
    end

    # Pins vCPU `vcpu` to host CPUs `cpus` (`-p vcpu:cpu`, bhyve_config
    # `vcpu.N.cpuset`): `pin 0, 2`, `pin 1, "4-5"`.
    def pin(vcpu : Int, cpus : Cpuset::CPUs) : Nil
      invalid("vcpu must be 0..#{UInt16::MAX - 2}") unless 0 <= vcpu < UInt16::MAX - 1
      list = Cpuset.list(cpus)
      invalid("pin needs at least one host CPU") if list.empty?
      @globals["vcpu.#{vcpu}.cpuset"] = list.join(',')
    end

    # Bounds the whole bhyve process (vCPU and device threads) to host CPUs
    # `cpus`, right after it starts (cpuset(2)); see `Guest#cpuset`.
    def host_cpus(cpus : Cpuset::CPUs) : Nil
      list = Cpuset.list(cpus)
      invalid("host_cpus needs at least one CPU") if list.empty?
      @host_cpu_list = list
    end

    # The host CPUs of `host_cpus`, if any.
    getter host_cpu_list : Array(Int32)? = nil

    # Wires guest memory (it cannot be swapped out, `-S`).
    def wire_memory(value : Bool = true) : Nil
      flag("memory.wired", value)
    end

    # Boots the UEFI firmware (package bhyve-firmware). `vars:` is a file
    # where the firmware keeps its variables (copy it from
    # `BHYVE_UEFI_VARS.fd` per VM).
    def uefi(vars : String? = nil, firmware : String = UEFI_FIRMWARE) : Nil
      bootrom(firmware, vars: vars)
    end

    # Boots a boot ROM (firmware image).
    def bootrom(path : String, vars : String? = nil) : Nil
      @globals["bootrom"] = path
      vars ? (@globals["bootvars"] = vars) : @globals.delete("bootvars")
    end

    # Loads a FreeBSD kernel with bhyveload(8) before starting (no firmware):
    # from `disk` (default: the first disk), with the loader's console on
    # `console` (a nmdm(4) device; default stdio) and `host_root` as host://.
    def bhyveload(disk : String? = nil, console : String? = nil, host_root : String? = nil,
                  env : Hash(String, String) = {} of String => String) : Nil
      @loader = Bhyveload.new(disk, console, host_root, env.map { |key, value| "#{key}=#{value}" })
    end

    def acpi(value : Bool = true) : Nil
      flag("acpi_tables", value)
    end

    # Destroys the VM when the guest powers off (`-D`).
    def destroy_on_poweroff(value : Bool = true) : Nil
      flag("destroy_on_poweroff", value)
    end

    # The SMBIOS UUID.
    def uuid(value : String) : Nil
      invalid("bad UUID #{value.inspect}") unless value =~ /\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z/
      @globals["uuid"] = value
    end

    # The guest's real time clock keeps UTC instead of local time (`-u`).
    def utc_clock(value : Bool = true) : Nil
      flag("rtc.use_localtime", !value)
    end

    # Idle vCPUs yield the host CPU (`-H`); recommended.
    def vmexit_on_hlt(value : Bool = true) : Nil
      flag("x86.vmexit_on_hlt", value)
    end

    def vmexit_on_pause(value : Bool = true) : Nil
      flag("x86.vmexit_on_pause", value)
    end

    # Inject a fault for unknown MSRs (default) or ignore them (`-w`).
    def strict_msr(value : Bool = true) : Nil
      flag("x86.strictmsr", value)
    end

    # Local APICs in x2APIC mode (`-x`).
    def x2apic(value : Bool = true) : Nil
      flag("x86.x2apic", value)
    end

    # A gdb(1) remote debug server (`-G`).
    def gdb(port : Int, address : String = "localhost", wait : Bool = false) : Nil
      @globals["gdb.port"] = port.to_s
      @globals["gdb.address"] = address
      flag("gdb.wait", wait)
    end

    # Any bhyve_config(5) variable.
    def set(key : String, value) : Nil
      invalid("bad variable name #{key.inspect}") unless key =~ /\A[A-Za-z0-9_.\-]+\z/
      @globals[key] = value.is_a?(Bool) ? value.to_s : value.to_s
    end

    private def flag(key : String, value : Bool) : Nil
      @globals[key] = value.to_s
    end

    # --- serial ports --------------------------------------------------------

    # The guest's first serial port (COM1, the console of most guests):
    # `:stdio` (the bhyve process's stdin/stdout), a device path (a nmdm(4)
    # side like `"/dev/nmdm0A"`), or `tcp: "127.0.0.1:4444"`.
    def console(target : Symbol | String? = nil, tcp : String? = nil) : Nil
      serial(1, target, tcp: tcp)
    end

    # COM1 … COM4.
    def serial(port : Int, target : Symbol | String? = nil, tcp : String? = nil) : Nil
      invalid("serial ports are 1..4") unless 1 <= port <= 4
      prefix = "lpc.com#{port}"
      @globals.delete("#{prefix}.path")
      @globals.delete("#{prefix}.tcp")
      if tcp
        @globals["#{prefix}.tcp"] = tcp
      elsif target == :stdio || target.nil?
        @globals["#{prefix}.path"] = "stdio"
      elsif target.is_a?(String)
        @globals["#{prefix}.path"] = target
      else
        invalid("serial port target must be :stdio, a device path or tcp:")
      end
    end

    # --- PCI devices ---------------------------------------------------------

    # A disk: `type` is `:virtio` (virtio-blk, default), `:nvme` or `:ahci`.
    def disk(path : String, type : Symbol = :virtio, readonly : Bool = false, nocache : Bool = false,
             sync : Bool = false, nodelete : Bool = false, sectorsize : String | Int? = nil,
             slot : Int? = nil) : Nil
      options = {} of String => String
      options["ro"] = "true" if readonly
      options["nocache"] = "true" if nocache
      options["sync"] = "true" if sync
      options["nodelete"] = "true" if nodelete
      options["sectorsize"] = sectorsize.to_s if sectorsize
      case type
      when :virtio, :nvme
        device(slot, type == :nvme ? "nvme" : "virtio-blk", {"path" => path}.merge(options))
      when :ahci
        port = {"port.0.type" => "hd", "port.0.path" => path}
        options.each { |key, value| port["port.0.#{key}"] = value }
        device(slot, "ahci", port)
      else
        invalid("disk type must be :virtio, :nvme or :ahci")
      end
    end

    # A CD-ROM image (an AHCI CD drive).
    def cdrom(path : String, slot : Int? = nil) : Nil
      device(slot, "ahci", {"port.0.type" => "cd", "port.0.path" => path})
    end

    # A network interface: `backend` is a tap(4) / vmnet interface name
    # (`"tap0"`), `"netgraph"`, `"netmap:ix0"`, or `:slirp` (a user space
    # network stack; `hostfwd: ["tcp::2222-:22"]` forwards host ports).
    # `type` is `:virtio` (virtio-net, default) or `:e1000`.
    #
    # With the `:netgraph` backend the interface attaches to a netgraph node:
    # `path` (`"vmswitch:"`) and `peerhook` (a free hook there, e.g.
    # `FreeBSD::Netgraph::Bridge#free_link`), optionally naming bhyve's own
    # socket node and hook (`socket`, `hook`).
    def network(backend : String | Symbol = :slirp, type : Symbol = :virtio, mac : String? = nil, # ameba:disable Metrics/CyclomaticComplexity
                hostfwd : (Array(String) | String)? = nil, path : String? = nil, peerhook : String? = nil,
                socket : String? = nil, hook : String? = nil, slot : Int? = nil) : Nil
      model = case type
              when :virtio then "virtio-net"
              when :e1000  then "e1000"
              else              invalid("network type must be :virtio or :e1000")
              end
      options = {"backend" => backend.to_s}
      if mac
        invalid("bad MAC address #{mac.inspect}") unless mac =~ /\A([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\z/
        options["mac"] = mac
      end
      if hostfwd
        invalid("hostfwd needs the :slirp backend") unless backend.to_s == "slirp"
        options["hostfwd"] = hostfwd.is_a?(Array) ? hostfwd.join(';') : hostfwd
      end
      if backend.to_s == "netgraph"
        invalid("the netgraph backend needs path: and peerhook:") unless path && peerhook
        options["path"] = path.ends_with?(':') ? path : "#{path}:"
        options["peerhook"] = peerhook
        options["socket"] = socket if socket
        options["hook"] = hook if hook
      elsif path || peerhook || socket || hook
        invalid("path:, peerhook:, socket: and hook: are for the netgraph backend")
      end
      device(slot, model, options)
    end

    # A VNC framebuffer (UEFI guests) and a USB tablet for the pointer.
    def framebuffer(vnc : String = "127.0.0.1:5900", width : Int = 1024, height : Int = 768,
                    wait : Bool = false, password : String? = nil, slot : Int? = nil) : Nil
      options = {"tcp" => vnc, "w" => width.to_s, "h" => height.to_s}
      options["wait"] = "true" if wait
      options["password"] = password if password
      device(slot, "fbuf", options)
      device(nil, "xhci", {"slot.1.device" => "tablet"})
    end

    # A virtio random number generator.
    def random(slot : Int? = nil) : Nil
      device(slot, "virtio-rnd", {} of String => String)
    end

    # A host directory shared with the guest (virtio-9p), mounted in the
    # guest by `name`.
    def share(name : String, path : String, readonly : Bool = false, slot : Int? = nil) : Nil
      options = {"sharename" => name, "path" => path}
      options["ro"] = "true" if readonly
      device(slot, "virtio-9p", options)
    end

    # A host PCI device passed through (`"2/0/0"` = bus/slot/function; the
    # device must be reserved for ppt(4)).
    def passthru(address : String, slot : Int? = nil) : Nil
      parts = address.split('/')
      invalid("passthru address must be bus/slot/function") unless parts.size == 3 && parts.all?(&.to_i?)
      device(slot, "passthru", {"bus" => parts[0], "slot" => parts[1], "func" => parts[2]})
    end

    # Any PCI device model with its settings.
    def pci(model : String, options : Hash(String, String) = {} of String => String, slot : Int? = nil) : Nil
      device(slot, model, options)
    end

    private def device(slot : Int?, model : String, options : Hash(String, String)) : Nil
      slot ||= free_slot
      invalid("PCI slot #{slot} out of range 1..30") unless 1 <= slot <= 30
      invalid("PCI slot #{slot} is taken") if @devices.has_key?(slot)
      @devices[slot] = {"device" => model}.merge(options)
    end

    private def free_slot : Int32
      (1..30).find { |slot| !@devices.has_key?(slot) } || invalid("no free PCI slot left")
    end

    # --- output --------------------------------------------------------------

    # The disks, in slot order (paths), used by bhyveload by default.
    def disks : Array(String)
      @devices.keys.sort!.compact_map do |slot|
        device = @devices[slot]
        case device["device"]
        when "virtio-blk", "nvme" then device["path"]?
        when "ahci"               then device["port.0.type"]? == "hd" ? device["port.0.path"]? : nil
        end
      end
    end

    # Memory size as given (`"256M"` by default, like bhyve).
    def memory_size : String
      @globals["memory.size"]? || "256M"
    end

    # The complete bhyve_config(5) variables, host bridge and LPC bridge
    # included.
    def to_config : Hash(String, String)
      config = @globals.dup
      config["pci.0.0.0.device"] = "hostbridge"
      config["pci.0.31.0.device"] = "lpc"
      @devices.keys.sort!.each do |slot|
        @devices[slot].each { |key, value| config["pci.0.#{slot}.0.#{key}"] = value }
      end
      config
    end

    # The configuration as a flat config file (`bhyve -k`).
    def to_s(io : IO) : Nil
      to_config.each { |key, value| io << key << '=' << value << '\n' }
    end

    # The bhyve(8) arguments that run this spec.
    def to_args : Array(String)
      args = [] of String
      to_config.each { |key, value| args << "-o" << "#{key}=#{value}" }
      args << @name
      args
    end
  end

  # Builds a `Spec` with the DSL without starting anything.
  def self.spec(name : String, &) : Spec
    spec = Spec.new(name)
    with spec yield spec
    spec
  end
end
