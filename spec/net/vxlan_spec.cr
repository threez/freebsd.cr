require "./spec_helper"

private alias Vx = FreeBSD::Net::Vxlan

describe "FreeBSD::Net VXLAN settings" do
  it "records and validates the vxlan_* directives" do
    spec = FreeBSD::Net::Spec.new
    spec.vxlan_settings.should be_nil
    spec.vxlan_id 108
    spec.vxlan_local "192.0.2.1"
    spec.vxlan_remote "192.0.2.2"
    spec.vxlan_local_port 4790
    spec.vxlan_remote_port Vx::LEGACY_PORT
    spec.vxlan_port_range 49152, 65535
    spec.vxlan_ttl 8
    spec.vxlan_learn false
    spec.vxlan_timeout 600
    spec.vxlan_max_addresses 100
    spec.vxlan_entry "02:00:00:00:00:09", "192.0.2.9"
    spec.remove_vxlan_entry "02:00:00:00:00:08"

    settings = spec.vxlan_settings || fail "no settings"
    settings.empty?.should be_false
    settings.vni.should eq(108)
    settings.local.try(&.to_s).should eq("192.0.2.1/32")
    settings.remote.try(&.ip).should eq("192.0.2.2")
    settings.local_port.should eq(4790)
    settings.remote_port.should eq(8472)
    settings.port_range.should eq({49152, 65535})
    settings.ttl.should eq(8)
    settings.learn.should be_false
    settings.timeout.should eq(600)
    settings.max_entries.should eq(100)
    settings.entries.map { |(mac, address)| {mac.to_s, address.ip} }.should eq([{"02:00:00:00:00:09", "192.0.2.9"}])
    settings.removed_entries.map(&.to_s).should eq(["02:00:00:00:00:08"])
  end

  it "records multicast groups and devices" do
    spec = FreeBSD::Net::Spec.new
    spec.vxlan_group "224.0.2.6"
    spec.vxlan_dev "em0"
    settings = spec.vxlan_settings || fail "no settings"
    settings.remote.try(&.ip).should eq("224.0.2.6")
    settings.device.should eq("em0")

    spec.vxlan_group "ff02::1234"
    spec.vxlan_settings.try(&.remote).try(&.inet6?).should be_true
  end

  it "refuses bad values before anything changes" do
    spec = FreeBSD::Net::Spec.new
    expect_raises(FreeBSD::Net::InvalidError, /VNI must be 0..16777215/) { spec.vxlan_id 16_777_216 }
    expect_raises(FreeBSD::Net::InvalidError, /VNI/) { spec.vxlan_id -1 }
    expect_raises(FreeBSD::Net::InvalidError, /host address/) { spec.vxlan_local "192.0.2.0/24" }
    expect_raises(FreeBSD::Net::InvalidError, /multicast/) { spec.vxlan_local "224.0.2.6" }
    expect_raises(FreeBSD::Net::InvalidError, /not a multicast address/) { spec.vxlan_group "192.0.2.2" }
    expect_raises(FreeBSD::Net::InvalidError, /invalid address/) { spec.vxlan_remote "nonsense" }
    expect_raises(FreeBSD::Net::InvalidError, /local port/) { spec.vxlan_local_port 0 }
    expect_raises(FreeBSD::Net::InvalidError, /remote port/) { spec.vxlan_remote_port 70_000 }
    expect_raises(FreeBSD::Net::InvalidError, /backwards/) { spec.vxlan_port_range 2000, 1000 }
    expect_raises(FreeBSD::Net::InvalidError, /TTL/) { spec.vxlan_ttl 256 }
    expect_raises(FreeBSD::Net::InvalidError, /timeout/) { spec.vxlan_timeout 86_401 }
    expect_raises(FreeBSD::Net::InvalidError, /table size/) { spec.vxlan_max_addresses 2001 }
    expect_raises(FreeBSD::Net::InvalidError, /invalid MAC/) { spec.vxlan_entry "nope", "192.0.2.9" }
    expect_raises(FreeBSD::Net::InvalidError, /interface name/) { spec.vxlan_dev "" }
    spec.vxlan_settings.try(&.empty?).should be_true
  end

  it "encodes sockaddrs the way the kernel reads them" do
    v4 = Vx.sockaddr(FreeBSD::Net::IPAddress.parse("192.0.2.7"))
    v4.to_slice[0, 8].to_a.should eq([16, 2, 0, 0, 192, 0, 2, 7])
    v6 = Vx.sockaddr(FreeBSD::Net::IPAddress.parse("2001:db8::7"))
    v6[0].should eq(28)
    v6[1].should eq(FreeBSD::Net::AF_INET6)
    v6.to_slice[8, 4].to_a.should eq([0x20, 0x01, 0x0d, 0xb8])
    v6[23].should eq(7)

    Vx.address_from(v4).try(&.ip).should eq("192.0.2.7")
    Vx.address_from(v6).try(&.ip).should eq("2001:db8::7")
    Vx.address_from(StaticArray(UInt8, 28).new(0_u8)).should be_nil
    unspecified = Vx.sockaddr(FreeBSD::Net::IPAddress.parse("0.0.0.0"))
    Vx.address_from(unspecified).should be_nil

    port = StaticArray(UInt8, 28).new(0_u8)
    port[2], port[3] = 0x12_u8, 0xb5_u8 # 4789, big endian
    Vx.port_from(port).should eq(4789)
  end

  it "recognizes multicast groups" do
    Vx.multicast?(FreeBSD::Net::IPAddress.parse("224.0.2.6")).should be_true
    Vx.multicast?(FreeBSD::Net::IPAddress.parse("239.255.0.1")).should be_true
    Vx.multicast?(FreeBSD::Net::IPAddress.parse("240.0.0.1")).should be_false
    Vx.multicast?(FreeBSD::Net::IPAddress.parse("192.0.2.1")).should be_false
    Vx.multicast?(FreeBSD::Net::IPAddress.parse("ff05::1")).should be_true
    Vx.multicast?(FreeBSD::Net::IPAddress.parse("2001:db8::1")).should be_false
  end

  it "parses the forwarding table dump" do
    text = "\nS 0x01 02:00:00:00:00:09      192.0.2.9 00000000\nD 0x00 AA:BB:CC:00:11:22   192.0.2.77 00001234\n"
    entries = Vx::Entry.parse_dump(text)
    entries.size.should eq(2)
    entries[0].static?.should be_true
    entries[0].mac.to_s.should eq("02:00:00:00:00:09")
    entries[0].address.ip.should eq("192.0.2.9")
    entries[1].static?.should be_false
    entries[1].mac.to_s.should eq("aa:bb:cc:00:11:22")
    entries[1].expires.should eq(1234)
    Vx::Entry.parse_dump("").should be_empty
  end

  it "keeps vxlan-free specs empty" do
    FreeBSD::Net::Spec.new.vxlan_settings.should be_nil
    FreeBSD::Net::Vxlan::Settings.new.empty?.should be_true
  end
end

describe "FreeBSD::Net interface group names" do
  it "records group directives and checks the names" do
    spec = FreeBSD::Net::Spec.new
    spec.group "dmz", "tenant_a"
    spec.remove_group "old"
    spec.add_groups.should eq(["dmz", "tenant_a"])
    spec.remove_groups.should eq(["old"])
    expect_raises(FreeBSD::Net::InvalidError, /must not end in a digit/) { spec.group "dmz1" }
    expect_raises(FreeBSD::Net::InvalidError, /invalid group name/) { spec.group "" }
    expect_raises(FreeBSD::Net::InvalidError, /invalid group name/) { spec.group "a" * 16 }
    spec.group "a" * 15
  end
end
