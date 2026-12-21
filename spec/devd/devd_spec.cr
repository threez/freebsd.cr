require "./spec_helper"
require "../../src/freebsd/devd/rctl"

private alias Devd = FreeBSD::Devd

describe FreeBSD::Devd::Event do
  it "parses notifications" do
    event = Devd::Event.parse("!system=IFNET subsystem=em0 type=LINK_UP\n")
    event.notify?.should be_true
    event.system.should eq("IFNET")
    event.subsystem.should eq("em0")
    event.type.should eq("LINK_UP")
    event.data.should be_empty
    event.device.should be_nil
    event.raw.should eq("!system=IFNET subsystem=em0 type=LINK_UP")
    event.to_s.should eq(event.raw)

    rename = Devd::Event.parse("!system=IFNET subsystem=epair0b type=RENAME name=jail0")
    rename["name"].should eq("jail0")
    rename["missing"]?.should be_nil

    zfs = Devd::Event.parse(%(!system=ZFS subsystem=ZFS type=sysevent.fs.zfs.pool_create version=0 class=sysevent.fs.zfs.pool_create pool="tank" pool_guid=0x1d2b pool_state=0 pool_context=0 history_hostname="ci host" time=1700000000 0))
    zfs.type.should eq("sysevent.fs.zfs.pool_create")
    zfs["pool"].should eq("tank")
    zfs["history_hostname"].should eq("ci host")
    zfs.words.should eq(["0"])

    quoted = Devd::Event.parse(%(!system=USER subsystem=x type=y msg="say \\"hi\\" \\\\ bye"))
    quoted["msg"].should eq(%(say "hi" \\ bye))

    cdev = Devd::Event.parse("!system=DEVFS subsystem=CDEV type=CREATE cdev=ugen0.2")
    cdev.matches?(system: "DEVFS", type: "CREATE").should be_true
    cdev.matches?(system: "DEVFS", type: "DESTROY").should be_false
    cdev.matches?(subsystem: /\ACDEV\z/).should be_true
    cdev.matches?.should be_true
  end

  it "parses device attach, detach and nomatch events" do
    attach = Devd::Event.parse("+uhub1 at bus=0 hubaddr=1 port=2 devaddr=2 interface=0 ugen=ugen0.2 vendor=0x0409 product=0x55aa devclass=0x09 intclass=0x09 on usbus0")
    attach.attach?.should be_true
    attach.system.should eq("device")
    attach.type.should eq("ATTACH")
    attach.device.should eq("uhub1")
    attach.parent.should eq("usbus0")
    attach["vendor"].should eq("0x0409")
    attach["ugen"].should eq("ugen0.2")

    detach = Devd::Event.parse("-da0 at bus=0 target=0 lun=0 on umass-sim0")
    detach.detach?.should be_true
    detach.device.should eq("da0")
    detach.parent.should eq("umass-sim0")
    detach.matches?(system: "device", type: "DETACH").should be_true

    nomatch = Devd::Event.parse("? at slot=31 function=3 dbsf=pci0:0:31:3 handle=\\_SB_.PCI0.SBUS vendor=0x8086 device=0x9da3 class=0x0c0500 on pci0")
    nomatch.nomatch?.should be_true
    nomatch.device.should be_nil
    nomatch.subsystem.should eq("")
    nomatch.parent.should eq("pci0")
    nomatch["class"].should eq("0x0c0500")
    nomatch["handle"].should eq("\\_SB_.PCI0.SBUS")

    Devd::Event.parse("+acpi0").device.should eq("acpi0")
  end

  it "rejects lines that are not events" do
    expect_raises(Devd::ParseError, /empty/) { Devd::Event.parse("\n") }
    expect_raises(Devd::ParseError, /not a devd event/) { Devd::Event.parse("hello") }
    expect_raises(Devd::ParseError, /without system/) { Devd::Event.parse("!subsystem=x type=y") }
  end

  it "decodes rctl devctl matches" do
    event = Devd::Event.parse("!system=RCTL subsystem=rule type=matched rule=process:4242:vmemoryuse:devctl=1048576 pid=4242 ruid=1001 jail=web")
    match = event.rctl.not_nil!
    match.rule.should eq(FreeBSD::Rctl::Rule.parse("process:4242:vmemoryuse:devctl=1048576"))
    match.resource.should eq(FreeBSD::Rctl::Resource::Vmemoryuse)
    match.pid.should eq(4242)
    match.ruid.should eq(1001)
    match.jail.should eq("web")
    match.host?.should be_false
    match.event.should eq(event)

    host = Devd::Event.parse("!system=RCTL subsystem=rule type=matched rule=user:0:maxproc:devctl=10/process pid=1 ruid=0 jail=0").rctl.not_nil!
    host.host?.should be_true
    host.rule.per.should eq(FreeBSD::Rctl::Subject::Kind::Process)

    Devd::Event.parse("!system=IFNET subsystem=em0 type=LINK_UP").rctl.should be_nil
    Devd::Event.parse("!system=RCTL subsystem=rule type=matched rule=garbage pid=1 ruid=0 jail=0").rctl.should be_nil
    Devd::Event.parse("!system=RCTL subsystem=rule type=matched rule=process:1:maxproc:devctl=1").rctl.should be_nil
  end
end

describe FreeBSD::Devd::Connection do
  {% if flag?(:freebsd) %}
    it "reads events from the seqpacket socket" do
      messages = [
        "!system=IFNET subsystem=em0 type=LINK_UP\n",
        "+uhub1 at port=2 on usbus0\n",
        "not an event\n",
        "!system=RCTL subsystem=rule type=matched rule=process:7:maxproc:devctl=1 pid=7 ruid=0 jail=0\n",
        "!system=IFNET subsystem=em0 type=LINK_DOWN\n",
      ]
      with_fake_devd(Socket::Type::SEQPACKET, messages) do |path|
        devd = Devd.open(path)
        devd.path.should eq(path)
        devd.receive.try(&.type).should eq("LINK_UP")
        devd.receive.try(&.device).should eq("uhub1")
        devd.receive_rctl(1.second).try(&.pid).should eq(7)
        devd.wait_for(system: "IFNET", timeout: 1.second).try(&.type).should eq("LINK_DOWN")
        devd.receive(50.milliseconds).should be_nil
        devd.close
        devd.closed?.should be_true
      end
    end

    it "splits the stream socket at newlines and ends at EOF" do
      messages = [
        "!system=IFNET subsystem=em0 type=LINK_UP\n!system=IFNET sub",
        "system=em1 type=LINK_UP\n!system=ZFS subsystem=ZFS type=x\n",
      ]
      with_fake_devd(Socket::Type::STREAM, messages) do |path|
        seen = [] of String
        events = Devd.open(path).channel(system: "IFNET")
        2.times { seen << events.receive.subsystem }
        seen.should eq(["em0", "em1"])
      end
    end

    it "yields filtered events with listen and ends when devd goes away" do
      messages = ["!system=IFNET subsystem=em0 type=LINK_UP\n", "!system=IFNET subsystem=em0 type=LINK_DOWN\n"]
      with_fake_devd(Socket::Type::SEQPACKET, messages) do |path|
        Devd.listen(type: "LINK_DOWN", path: path) do |event|
          event.type.should eq("LINK_DOWN")
          break
        end
      end
    end

    it "reports devd not running" do
      path = File.tempname("crdevd-none")
      Devd.running?(path).should be_false
      expect_raises(Devd::NotRunningError, /devd is not running/) { Devd.open(path) }
    end
  {% end %}
end

describe "FreeBSD::Devd hardening (SYS-12)" do
  it "keeps the first system/subsystem/type when a field repeats" do
    event = Devd::Event.parse("!system=IFNET subsystem=em0 type=LINK_UP name=x type=RENAME system=EVIL")
    event.system.should eq("IFNET")
    event.type.should eq("LINK_UP")
    event.subsystem.should eq("em0")
  end

  it "closes the connection on a line that never ends" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    chunk = "x" * 60_000
    with_fake_devd(Socket::Type::STREAM, [chunk, chunk, chunk]) do |path|
      devd = Devd.open(path)
      expect_raises(Devd::LineTooLongError) { devd.receive }
      devd.closed?.should be_true
    end
  end
end
