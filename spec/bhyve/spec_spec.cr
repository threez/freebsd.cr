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
