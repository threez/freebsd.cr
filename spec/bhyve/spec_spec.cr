require "./spec_helper"

describe FreeBSD::Bhyve::Spec do
  it "builds bhyve_config(5) variables" do
    spec = FreeBSD::Bhyve.spec("web") do
      cpus 2
      memory "1G"
      uefi
      disk "/vm/web.img"
      cdrom "/iso/install.iso"
      network "tap0", mac: "58:9c:fc:00:00:01"
      console "/dev/nmdm0A"
      vmexit_on_hlt
      destroy_on_poweroff
    end
    spec.to_config.should eq({
      "name"                  => "web",
      "cpus"                  => "2",
      "memory.size"           => "1G",
      "bootrom"               => FreeBSD::Bhyve::UEFI_FIRMWARE,
      "lpc.com1.path"         => "/dev/nmdm0A",
      "x86.vmexit_on_hlt"     => "true",
      "destroy_on_poweroff"   => "true",
      "pci.0.0.0.device"      => "hostbridge",
      "pci.0.31.0.device"     => "lpc",
      "pci.0.1.0.device"      => "virtio-blk",
      "pci.0.1.0.path"        => "/vm/web.img",
      "pci.0.2.0.device"      => "ahci",
      "pci.0.2.0.port.0.type" => "cd",
      "pci.0.2.0.port.0.path" => "/iso/install.iso",
      "pci.0.3.0.device"      => "virtio-net",
      "pci.0.3.0.backend"     => "tap0",
      "pci.0.3.0.mac"         => "58:9c:fc:00:00:01",
    })
    spec.disks.should eq(["/vm/web.img"])
    spec.to_s.lines.first.should eq("name=web")
    spec.to_args.last.should eq("web")
    spec.to_args.first(2).should eq(["-o", "name=web"])
  end

  it "records rctl limits for the bhyve process, outside the config" do
    spec = FreeBSD::Bhyve.spec("lim") do
      memory "512M"
      limit :pcpu, 200
      limits { writebps "50m", action: :throttle }
    end
    spec.to_config.keys.none?(&.includes?("pcpu")).should be_true
    spec.limits.map(&.for(FreeBSD::Rctl.process(7)).to_s).should eq([
      "process:7:pcpu:deny=200",
      "process:7:writebps:throttle=52428800",
    ])
  end

  it "assigns slots in order and honours slot:" do
    spec = FreeBSD::Bhyve.spec("slots") do
      disk "/a.img", slot: 5
      disk "/b.img"
      random
    end
    config = spec.to_config
    config["pci.0.5.0.path"].should eq("/a.img")
    config["pci.0.1.0.path"].should eq("/b.img")
    config["pci.0.2.0.device"].should eq("virtio-rnd")
    expect_raises(FreeBSD::Bhyve::InvalidError, /taken/) { spec.disk("/c.img", slot: 5) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /out of range/) { spec.disk("/c.img", slot: 31) }
  end

  it "refuses bad values at once" do
    expect_raises(FreeBSD::Bhyve::InvalidError, /invalid VM name/) { FreeBSD::Bhyve.spec("a/b") { } }
    spec = FreeBSD::Bhyve::Spec.new("bad")
    expect_raises(FreeBSD::Bhyve::InvalidError, /memory size/) { spec.memory("lots") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /cpus/) { spec.cpus(0) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /MAC/) { spec.network("tap0", mac: "zz") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /hostfwd needs/) { spec.network("tap0", hostfwd: "tcp::22-:22") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /netgraph backend needs/) { spec.network(:netgraph, path: "sw:") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /for the netgraph backend/) { spec.network("tap0", peerhook: "link0") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /serial ports/) { spec.serial(5, :stdio) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /UUID/) { spec.uuid("nope") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /passthru/) { spec.passthru("2:0:0") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /disk type/) { spec.disk("/x", type: :floppy) }
  end

  # The oracle: bhyve(8) parses the equivalent command line and our
  # variables into the same configuration.
  it "says what bhyve(8) itself makes of the equivalent command line" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    pending!("no bhyve(8)") unless File::Info.executable?(FreeBSD::Bhyve::BHYVE)
    spec = FreeBSD::Bhyve.spec("oracle") do
      cpus 2
      memory "1G"
      wire_memory
      vmexit_on_hlt
      strict_msr false
      x2apic
      utc_clock
      bootrom "/fw.fd", vars: "/vars.fd"
      uuid "11111111-2222-3333-4444-555555555555"
      console :stdio
      disk "/vm/a.img", readonly: true, nocache: true, sectorsize: 4096
      cdrom "/iso/x.iso"
      disk "/vm/b.img", type: :ahci
      disk "/vm/c.img", type: :nvme
      network "tap0", mac: "58:9c:fc:00:00:01"
      network :slirp, type: :e1000, hostfwd: "tcp::2222-:22"
      network :netgraph, path: "crsw", peerhook: "link3", socket: "vm0", hook: "vmlink", slot: 12
      framebuffer vnc: "0.0.0.0:5900", width: 1024, height: 768, wait: true
      random slot: 9
      share "share", "/srv", readonly: true
      passthru "2/0/0"
    end
    argv = ["-c", "2", "-m", "1G", "-S", "-H", "-w", "-x", "-u", "-l", "bootrom,/fw.fd,/vars.fd", "-U", "11111111-2222-3333-4444-555555555555", "-s", "0,hostbridge", "-s", "31,lpc", "-l", "com1,stdio", "-s", "1,virtio-blk,/vm/a.img,ro,nocache,sectorsize=4096", "-s", "2,ahci,cd:/iso/x.iso", "-s", "3,ahci,hd:/vm/b.img", "-s", "4,nvme,/vm/c.img", "-s", "5,virtio-net,tap0,mac=58:9c:fc:00:00:01", "-s", "6,e1000,slirp,hostfwd=tcp::2222-:22", "-s", "7,fbuf,tcp=0.0.0.0:5900,w=1024,h=768,wait", "-s", "8,xhci,tablet", "-s", "9,virtio-rnd", "-s", "10,virtio-9p,share=/srv,ro", "-s", "11,passthru,2/0/0", "-s", "12,virtio-net,netgraph,path=crsw:,peerhook=link3,socket=vm0,hook=vmlink", "oracle"]
    ours = bhyve_dump(spec.to_args)
    theirs = bhyve_dump(argv)
    ours.should eq(theirs)
  end

  it "says what bhyve(8) makes of NUMA, TPM, SMBIOS and the other devices" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    pending!("no bhyve(8)") unless File::Info.executable?(FreeBSD::Bhyve::BHYVE)
    spec = FreeBSD::Bhyve.spec("oracle2") do
      cpus 4
      memory "2G"
      uefi
      numa 0, cpus: 0..1, size: "1G"
      numa 1, cpus: [2, 3], size: "1G", policy: "prefer:0"
      tpm "/var/run/swtpm.sock"
      pc_testdev
      fw_cfg_interface :qemu
      guest_memory_in_core
      strict_io
      mptable false
      virtio_msix false
      keyboard_layout "de_noacc"
      smbios :system, manufacturer: "ACME", serial_number: "S-42"
      smbios :bios, vendor: "ACME BIOS"
      ahci do
        disk "/vm/a.img", serial: "A1", model: "ACME SSD", revision: "1.0", rpm: 1
        cdrom "/iso/x.iso"
      end
      disk "/vm/b.img", serial: "B2"
      memory_disk 1024, serial: "NV1"
      network "tap0", mtu: 9000
      virtio_console({"org.qemu.guest_agent.0" => "/tmp/qga.sock", "port2" => "/tmp/p2.sock"})
      input "/dev/input/event0"
      scsi "/dev/cam/ctl", initiator: 2
      audio play: "/dev/dsp0", record: "/dev/dsp1"
      passthru "ppt0", rom: "/vm/gpu.rom"
    end
    argv = ["-c", "4", "-m", "2G", "-l", "bootrom,#{FreeBSD::Bhyve::UEFI_FIRMWARE}",
            "-n", "id=0,size=1G,cpus=0-1", "-n", "id=1,size=1G,cpus=2-3,domain_policy=prefer:0",
            "-l", "tpm,swtpm,/var/run/swtpm.sock", "-l", "pc-testdev", "-o", "lpc.fwcfg=qemu",
            "-C", "-e", "-Y", "-W", "-K", "de_noacc",
            "-o", "system.manufacturer=ACME", "-o", "system.serial_number=S-42", "-o", "bios.vendor=ACME BIOS",
            "-s", "0,hostbridge", "-s", "31,lpc",
            "-s", "1,ahci,hd:/vm/a.img,ser=A1,model=ACME SSD,rev=1.0,nmrr=1,cd:/iso/x.iso",
            "-s", "2,virtio-blk,/vm/b.img,ser=B2", "-s", "3,nvme,ram=1024,ser=NV1",
            "-s", "4,virtio-net,tap0,mtu=9000",
            "-s", "5,virtio-console,org.qemu.guest_agent.0=/tmp/qga.sock,port2=/tmp/p2.sock",
            "-s", "6,virtio-input,/dev/input/event0", "-s", "7,virtio-scsi,/dev/cam/ctl,iid=2",
            "-s", "8,hda,play=/dev/dsp0,rec=/dev/dsp1", "-s", "9,passthru,ppt0,rom=/vm/gpu.rom", "oracle2"]
    bhyve_dump(spec.to_args).should eq(bhyve_dump(argv))
    spec.numa_domains.should eq([0, 1])
  end

  it "passes fw_cfg items on the command line" do
    spec = FreeBSD::Bhyve.spec("fwcfg") do
      fw_cfg "opt/com.example/role", string: "web"
      fw_cfg "opt/com.example/conf", file: "/vm/conf.json"
    end
    spec.to_config["lpc.fwcfg"].should eq("qemu")
    spec.to_config.keys.none?(&.includes?("com.example")).should be_true
    spec.to_args.last(5).should eq(["-f", "opt/com.example/role,string=web", "-f", "opt/com.example/conf,file=/vm/conf.json", "fwcfg"])
    {% if flag?(:freebsd) %}
      if File::Info.executable?(FreeBSD::Bhyve::BHYVE)
        # bhyve(8) accepts them (config.dump stops after parsing)
        bhyve_dump(FreeBSD::Bhyve.spec("fwcfg2", &.fw_cfg("opt/x", string: "y")).to_args)["lpc.fwcfg"].should eq("qemu")
      end
    {% end %}
  end

  it "finds the first AHCI hard disk for bhyveload" do
    spec = FreeBSD::Bhyve.spec("ahci") do
      ahci do
        cdrom "/iso/x.iso"
        disk "/vm/root.img"
      end
    end
    spec.disks.should eq(["/vm/root.img"])
  end

  it "refuses bad values of the newer directives" do
    spec = FreeBSD::Bhyve::Spec.new("bad2")
    expect_raises(FreeBSD::Bhyve::InvalidError, /NUMA domain must/) { spec.numa(8, cpus: 0) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /needs at least one vCPU/) { spec.numa(0, cpus: [] of Int32) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /NUMA policy/) { spec.numa(0, cpus: 0, policy: "nearest") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /TPM type/) { spec.tpm("/dev/tpm0", type: :software) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /exactly one/) { spec.fw_cfg("opt/x") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /fw_cfg name/) { spec.fw_cfg("opt/x,y", string: "z") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /fw_cfg interface/) { spec.fw_cfg_interface(:acpi) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /no SMBIOS field/) { spec.smbios(:system, colour: "red") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /SMBIOS section/) { spec.smbios(:cpu, vendor: "x") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /serial must be/) { spec.disk("/x", serial: "S" * 21) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /serial must be/) { spec.disk("/x", serial: "a,b") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /for AHCI disks/) { spec.disk("/x", rpm: 1) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /rpm must/) { spec.disk("/x", type: :ahci, rpm: 7) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /needs at least one drive/) { spec.ahci { } }
    expect_raises(FreeBSD::Bhyve::InvalidError, /mtu: is for virtio-net/) { spec.network("tap0", type: :e1000, mtu: 9000) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /mtu must/) { spec.network("tap0", mtu: 10) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /1..16 ports/) { spec.virtio_console({} of String => String) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /port name/) { spec.virtio_console({"a b" => "/tmp/s"}) }
    expect_raises(FreeBSD::Bhyve::InvalidError, /play: or record:/) { spec.audio }
    expect_raises(FreeBSD::Bhyve::InvalidError, /passthru address/) { spec.passthru("gpu0") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /keyboard layout/) { spec.keyboard_layout("../x") }
    expect_raises(FreeBSD::Bhyve::InvalidError, /memory_disk/) { spec.memory_disk(0) }
  end

  it "records bhyveload settings" do
    spec = FreeBSD::Bhyve.spec("fbsd") do
      memory "512M"
      disk "/vm/fbsd.img"
      bhyveload console: "/dev/nmdm1A", env: {"boot_verbose" => "YES"}
    end
    loader = spec.loader || fail "no bhyveload"
    loader.console.should eq("/dev/nmdm1A")
    loader.environment.should eq(["boot_verbose=YES"])
    spec.memory_size.should eq("512M")
    spec.to_config.has_key?("bootrom").should be_false
  end
end
