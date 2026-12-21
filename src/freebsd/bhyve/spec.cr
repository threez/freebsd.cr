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

    # fw_cfg(5) items (`-f name,string=…` / `file=…`): not configuration
    # variables, so they go on the command line (`#to_args`).
    getter fw_cfg_items = [] of String

    @globals = {} of String => String
    @secret_keys = Set(String).new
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
      @globals["memory.size"] = check_size(size)
    end

    private def check_size(size : String | Int) : String
      text = size.to_s
      invalid("bad memory size #{size.inspect}") unless text =~ /\A\d+[kKmMgGtT]?[bB]?\z/
      text
    end

    # A guest NUMA domain (`-n`, bhyve_config `domains.N.*`): domain `id`
    # (0..7) holds vCPUs `cpus` and `size` of the guest memory (default: the
    # memory split evenly over the domains). `policy` is the domainset(9)
    # policy for the host memory behind it, as for `cpuset -n`
    # (`"prefer:0"`, `"round-robin:0-1"`). Needs a boot ROM (`uefi`), not
    # bhyveload.
    #
    # ```
    # cpus 4
    # memory "4G"
    # uefi
    # numa 0, cpus: 0..1, size: "2G"
    # numa 1, cpus: 2..3, size: "2G", policy: "prefer:1"
    # ```
    def numa(id : Int, cpus : Cpuset::CPUs, size : String | Int? = nil, policy : String? = nil) : Nil
      invalid("NUMA domain must be 0..7") unless 0 <= id < 8
      list = Cpuset.list(cpus)
      invalid("NUMA domain #{id} needs at least one vCPU") if list.empty?
      prefix = "domains.#{id}"
      # as bhyve's -n writes it: runs as ranges ("0-1", not "0,1")
      @globals["#{prefix}.cpus"] = list.chunk_while { |a, b| b == a + 1 }
        .join(',') { |run| run.size == 1 ? run[0].to_s : "#{run[0]}-#{run[-1]}" }
      size ? (@globals["#{prefix}.size"] = check_size(size)) : @globals.delete("#{prefix}.size")
      if policy
        invalid("bad NUMA policy #{policy.inspect}") unless policy =~ /\A(first-touch|round-robin|prefer|interleave)(:[0-9,\-]+|:all)?\z/
        @globals["#{prefix}.domain_policy"] = policy
      else
        @globals.delete("#{prefix}.domain_policy")
      end
    end

    # The NUMA domain ids declared with `numa`.
    def numa_domains : Array(Int32)
      @globals.keys.compact_map { |key| key.match(/\Adomains\.(\d+)\.cpus\z/).try(&.[1].to_i) }.sort!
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

    # Includes guest memory in bhyve's core files (`-C`).
    def guest_memory_in_core(value : Bool = true) : Nil
      flag("memory.guest_in_core", value)
    end

    # Exits when the guest touches an I/O port bhyve does not emulate (`-e`).
    def strict_io(value : Bool = true) : Nil
      flag("x86.strictio", value)
    end

    # Logs every access to an unknown MSR.
    def verbose_msr(value : Bool = true) : Nil
      flag("x86.verbosemsr", value)
    end

    # Generates the MPTable (default); `mptable false` is `-Y`.
    def mptable(value : Bool = true) : Nil
      flag("x86.mptable", value)
    end

    # MSI-X interrupts for virtio devices (default); `virtio_msix false`
    # uses MSI (`-W`).
    def virtio_msix(value : Bool = true) : Nil
      flag("virtio_msix", value)
    end

    # Enables and maps PCI BARs before the guest runs (`pci.enable_bars`).
    def enable_pci_bars(value : Bool = true) : Nil
      flag("pci.enable_bars", value)
    end

    # The VNC keyboard layout (`-K`), a file name in
    # /usr/share/bhyve/kbdlayout (`"de_noacc"`, `"fr_dvorak"`).
    def keyboard_layout(name : String) : Nil
      invalid("bad keyboard layout #{name.inspect}") unless name =~ /\A[A-Za-z0-9_\-]+\z/
      @globals["keyboard.layout"] = name
    end

    # The PC debug/test device (`-l pc-testdev`).
    def pc_testdev(value : Bool = true) : Nil
      flag("lpc.pc-testdev", value)
    end

    # The firmware configuration interface: `:bhyve` (fwctl, the default)
    # or `:qemu` (QEMU's fw_cfg, which `fw_cfg` items need).
    def fw_cfg_interface(type : Symbol) : Nil
      invalid("fw_cfg interface must be :bhyve or :qemu") unless type.in?(:bhyve, :qemu)
      @globals["lpc.fwcfg"] = type.to_s
    end

    # Adds a fw_cfg file `name` (`-f`) with `string` or the contents of the
    # host `file`. Switches the fw_cfg interface to `:qemu`.
    #
    # ```
    # fw_cfg "opt/com.example/role", string: "web"
    # fw_cfg "opt/com.example/config", file: "/vm/web/config.json"
    # ```
    def fw_cfg(name : String, string : String? = nil, file : String? = nil) : Nil
      invalid("bad fw_cfg name #{name.inspect}") unless name =~ /\A[A-Za-z0-9_.\/\-]+\z/ && name.bytesize <= 55
      invalid("fw_cfg needs exactly one of string: and file:") unless string.nil? ^ file.nil?
      @globals["lpc.fwcfg"] = "qemu"
      @fw_cfg_items << (string ? "#{name},string=#{string}" : "#{name},file=#{file}")
    end

    # A TPM 2.0 device (`-l tpm`): `:swtpm` with the UNIX socket of a
    # running swtpm(8), or `:passthru` with the host's TPM (`"/dev/tpm0"`).
    # Windows 11 guests need one.
    def tpm(path : String, type : Symbol = :swtpm, version : String = "2.0") : Nil
      invalid("TPM type must be :swtpm or :passthru") unless type.in?(:swtpm, :passthru)
      @globals["tpm.type"] = type.to_s
      @globals["tpm.path"] = path
      @globals["tpm.version"] = version
    end

    # SMBIOS fields fixed by bhyve_config(5), per section.
    SMBIOS_FIELDS = {
      bios:    %w[vendor version release_date],
      system:  %w[family_name manufacturer product_name serial_number sku version],
      board:   %w[manufacturer product_name version serial_number asset_tag location],
      chassis: %w[manufacturer version serial_number asset_tag sku],
    }

    # SMBIOS identity the guest sees (dmidecode, `kenv smbios.*`):
    # `smbios :system, manufacturer: "ACME", serial_number: "42"`. Sections
    # and fields are those of `SMBIOS_FIELDS`.
    def smbios(section : Symbol, **fields) : Nil
      known = case section
              when :bios    then SMBIOS_FIELDS[:bios]
              when :system  then SMBIOS_FIELDS[:system]
              when :board   then SMBIOS_FIELDS[:board]
              when :chassis then SMBIOS_FIELDS[:chassis]
              else               invalid("SMBIOS section must be one of #{SMBIOS_FIELDS.keys.join(", ")}")
              end
      fields.each do |field, value|
        invalid("no SMBIOS field #{section}.#{field} (#{known.join(", ")})") unless known.includes?(field.to_s)
        @globals["#{section}.#{field}"] = value.to_s
      end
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
    #
    # `serial:` is the drive's serial number (up to 20 characters; guests
    # name disks by it, e.g. /dev/disk/by-id). AHCI drives also take
    # `model:` (40), `revision:` (8) and `rpm:` (1 = SSD).
    def disk(path : String, type : Symbol = :virtio, readonly : Bool = false, nocache : Bool = false,
             sync : Bool = false, nodelete : Bool = false, sectorsize : String | Int? = nil,
             serial : String? = nil, model : String? = nil, revision : String? = nil, rpm : Int? = nil,
             slot : Int? = nil) : Nil
      case type
      when :virtio, :nvme
        invalid("model:, revision: and rpm: are for AHCI disks") if model || revision || rpm
        options = {"path" => path}.merge(Spec.block_options(readonly, nocache, sync, nodelete, sectorsize))
        options["ser"] = Spec.identity(@name, "serial", serial, 20) if serial
        device(slot, type == :nvme ? "nvme" : "virtio-blk", options)
      when :ahci
        ahci(slot: slot) do |ports|
          ports.disk(path, readonly: readonly, nocache: nocache, sync: sync, nodelete: nodelete,
            sectorsize: sectorsize, serial: serial, model: model, revision: revision, rpm: rpm)
        end
      else
        invalid("disk type must be :virtio, :nvme or :ahci")
      end
    end

    # A CD-ROM image (an AHCI CD drive).
    def cdrom(path : String, serial : String? = nil, model : String? = nil, revision : String? = nil,
              slot : Int? = nil) : Nil
      ahci(slot: slot, &.cdrom(path, serial: serial, model: model, revision: revision))
    end

    # One AHCI controller with several drives (ports 0, 1, … in order), as
    # one PCI slot:
    #
    # ```
    # ahci do
    #   disk "/vm/a.img", serial: "A1"
    #   disk "/vm/b.img", rpm: 1
    #   cdrom "/iso/install.iso"
    # end
    # ```
    def ahci(slot : Int? = nil, &) : Nil
      ports = AhciPorts.new(@name)
      with ports yield ports
      invalid("an AHCI controller needs at least one drive") if ports.settings.empty?
      device(slot, "ahci", ports.settings)
    end

    # The drives of `Spec#ahci`.
    class AhciPorts
      # The port settings (`port.N.*`).
      getter settings = {} of String => String
      @count = 0

      def initialize(@vm : String)
      end

      # A hard disk on the next port.
      def disk(path : String, readonly : Bool = false, nocache : Bool = false, sync : Bool = false,
               nodelete : Bool = false, sectorsize : String | Int? = nil, serial : String? = nil,
               model : String? = nil, revision : String? = nil, rpm : Int? = nil) : Nil
        options = Spec.block_options(readonly, nocache, sync, nodelete, sectorsize)
        if rpm
          raise InvalidError.new("spec", "#{@vm}: rpm must be 0, 1 (SSD) or 1025..65534") unless rpm.in?(0, 1) || 1025 <= rpm <= 65534
          options["nmrr"] = rpm.to_s
        end
        port("hd", path, options, serial, model, revision)
      end

      # A CD drive on the next port.
      def cdrom(path : String, serial : String? = nil, model : String? = nil, revision : String? = nil) : Nil
        port("cd", path, {} of String => String, serial, model, revision)
      end

      private def port(type : String, path : String, options : Hash(String, String),
                       serial : String?, model : String?, revision : String?) : Nil
        raise InvalidError.new("spec", "#{@vm}: an AHCI controller has 32 ports") if @count == 32
        options["ser"] = Spec.identity(@vm, "serial", serial, 20) if serial
        options["model"] = Spec.identity(@vm, "model", model, 40) if model
        options["rev"] = Spec.identity(@vm, "revision", revision, 8) if revision
        prefix = "port.#{@count}"
        @settings["#{prefix}.type"] = type
        @settings["#{prefix}.path"] = path
        options.each { |key, value| @settings["#{prefix}.#{key}"] = value }
        @count += 1
      end
    end

    # :nodoc:
    def self.block_options(readonly : Bool, nocache : Bool, sync : Bool, nodelete : Bool,
                           sectorsize : String | Int?) : Hash(String, String)
      options = {} of String => String
      options["ro"] = "true" if readonly
      options["nocache"] = "true" if nocache
      options["sync"] = "true" if sync
      options["nodelete"] = "true" if nodelete
      options["sectorsize"] = sectorsize.to_s if sectorsize
      options
    end

    # :nodoc:
    def self.identity(vm : String, what : String, value : String, max : Int32) : String
      if value.empty? || value.bytesize > max || value.each_char.any? { |char| !char.ascii? || char.ascii_control? || char == ',' }
        raise InvalidError.new("spec", "#{vm}: #{what} must be 1..#{max} printable ASCII characters without ','")
      end
      value
    end

    # An NVMe drive backed by `megabytes` of host memory (a scratch disk,
    # gone when bhyve exits).
    def memory_disk(megabytes : Int, serial : String? = nil, slot : Int? = nil) : Nil
      invalid("memory_disk size must be positive") unless megabytes > 0
      options = {"ram" => megabytes.to_s}
      options["ser"] = Spec.identity(@name, "serial", serial, 20) if serial
      device(slot, "nvme", options)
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
    #
    # `mtu:` is the largest MTU a virtio-net interface offers the guest.
    def network(backend : String | Symbol = :slirp, type : Symbol = :virtio, mac : String? = nil, # ameba:disable Metrics/CyclomaticComplexity
                hostfwd : (Array(String) | String)? = nil, path : String? = nil, peerhook : String? = nil,
                socket : String? = nil, hook : String? = nil, mtu : Int? = nil, slot : Int? = nil) : Nil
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
      if mtu
        invalid("mtu: is for virtio-net") unless type == :virtio
        invalid("mtu must be 68..65535") unless 68 <= mtu <= 65535
        options["mtu"] = mtu.to_s
      end
      device(slot, model, options)
    end

    # A VNC framebuffer (UEFI guests) and a USB tablet for the pointer.
    def framebuffer(vnc : String = "127.0.0.1:5900", width : Int = 1024, height : Int = 768,
                    wait : Bool = false, password : String? = nil, slot : Int? = nil) : Nil
      options = {"tcp" => vnc, "w" => width.to_s, "h" => height.to_s}
      options["wait"] = "true" if wait
      if password
        invalid("the VNC password must not contain newlines or NUL bytes") if password.each_byte.any?(&.in?(0_u8, 10_u8, 13_u8))
        options["password"] = password
      end
      used = device(slot, "fbuf", options)
      @secret_keys << "pci.0.#{used}.0.password" if password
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

    # A host PCI device passed through: `"2/0/0"` (bus/slot/function) or a
    # ppt(4) device name (`"ppt0"`); the device must be reserved for ppt(4).
    # `rom:` is an option ROM the UEFI firmware runs to set it up (GPUs).
    def passthru(address : String, rom : String? = nil, slot : Int? = nil) : Nil
      options = if address =~ /\Appt\d+\z/
                  {"pptdev" => address}
                else
                  parts = address.split('/')
                  invalid("passthru address must be bus/slot/function or a ppt(4) name") unless parts.size == 3 && parts.all?(&.to_i?)
                  {"bus" => parts[0], "slot" => parts[1], "func" => parts[2]}
                end
      options["rom"] = rom if rom
      device(slot, "passthru", options)
    end

    # A virtio console with named ports, each connected to a UNIX socket
    # bhyve creates on the host (`{"org.qemu.guest_agent.0" =>
    # "/var/run/vm/web.qga"}`); guests see /dev/vport* or
    # /dev/virtio-ports/<name>.
    def virtio_console(ports : Hash(String, String), slot : Int? = nil) : Nil
      invalid("a virtio console has 1..16 ports") unless 1 <= ports.size <= 16
      options = {} of String => String
      ports.each_with_index do |(port, path), index|
        invalid("bad virtio console port name #{port.inspect}") unless port =~ /\A[A-Za-z0-9_.\-]+\z/
        options["port.#{index}.name"] = port
        options["port.#{index}.path"] = path
      end
      device(slot, "virtio-console", options)
    end

    # A host input event device (evdev(4), `"/dev/input/event0"`) passed to
    # the guest (virtio-input).
    def input(path : String, slot : Int? = nil) : Nil
      device(slot, "virtio-input", {"path" => path})
    end

    # A virtio SCSI controller backed by a CAM target layer port (ctl(4),
    # `"/dev/cam/ctl"` or `"/dev/cam/ctl<pp>.<vp>"`), with `initiator` as
    # the initiator id.
    def scsi(device path : String = "/dev/cam/ctl", initiator : Int? = nil, slot : Int? = nil) : Nil
      options = {"dev" => path}
      options["iid"] = initiator.to_s if initiator
      device(slot, "virtio-scsi", options)
    end

    # An Intel HD Audio controller playing to and recording from sound(4)
    # devices (`"/dev/dsp0"`).
    def audio(play : String? = nil, record : String? = nil, slot : Int? = nil) : Nil
      invalid("audio needs play: or record:") unless play || record
      options = {} of String => String
      options["play"] = play if play
      options["rec"] = record if record
      device(slot, "hda", options)
    end

    # Any PCI device model with its bhyve_config(5) settings, as they are
    # named in the configuration (`pci "virtio-console",
    # {"port.0.name" => "agent", "port.0.path" => "/tmp/agent.sock"}`).
    def pci(model : String, options : Hash(String, String) = {} of String => String, slot : Int? = nil) : Nil
      device(slot, model, options)
    end

    private def device(slot : Int?, model : String, options : Hash(String, String)) : Int32
      slot ||= free_slot
      invalid("PCI slot #{slot} out of range 1..30") unless 1 <= slot <= 30
      invalid("PCI slot #{slot} is taken") if @devices.has_key?(slot)
      @devices[slot] = {"device" => model}.merge(options)
      slot.to_i32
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
        when "ahci"
          port = (0...32).find { |index| device["port.#{index}.type"]? == "hd" }
          port.try { |index| device["port.#{index}.path"] }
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

    # True when the spec holds a secret (a VNC `password:`). `Guest` keeps
    # those off the command line (see `#to_args`).
    def secrets? : Bool
      !@secret_keys.empty?
    end

    # The configuration variables that hold secrets, as a bhyve_config(5)
    # file (`bhyve -k`), or nil without secrets.
    def secrets_config : String?
      return unless secrets?
      config = to_config
      String.build do |io|
        @secret_keys.each { |key| io << key << '=' << config[key] << '\n' if config.has_key?(key) }
      end
    end

    # The bhyve(8) arguments that run this spec. Arguments are visible to
    # every local user (`ps`, `procstat -c`): with *secrets_file* (a file made
    # by the caller, see `Guest`) the secret variables are left out and
    # `-k secrets_file` is passed instead. Without it they are in the
    # arguments.
    def to_args(secrets_file : String? = nil) : Array(String)
      args = [] of String
      args << "-k" << secrets_file if secrets_file
      to_config.each do |key, value|
        next if secrets_file && @secret_keys.includes?(key)
        args << "-o" << "#{key}=#{value}"
      end
      @fw_cfg_items.each { |item| args << "-f" << item }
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
