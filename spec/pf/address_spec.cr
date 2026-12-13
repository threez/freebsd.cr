require "./spec_helper"

alias PF = FreeBSD::PF

describe PF::Address do
  it "parses the pf.conf address forms" do
    PF::Address.parse("any").any_address?.should be_true
    PF::Address.parse(:any).any_address?.should be_true

    host = PF::Address.parse("192.0.2.1")
    host.kind.network?.should be_true
    host.family.inet?.should be_true
    host.prefix.should eq(32)
    host.to_s.should eq("192.0.2.1")

    net = PF::Address.parse("10.0.0.0/8")
    net.prefix.should eq(8)
    net.mask[0, 4].should eq(Bytes[255, 0, 0, 0])
    net.to_s.should eq("10.0.0.0/8")

    v6 = PF::Address.parse("2001:db8::/32")
    v6.family.inet6?.should be_true
    v6.to_s.should eq("2001:db8::/32")
    PF::Address.parse("::1").to_s.should eq("::1")

    PF::Address.parse("10.0.0.1 - 10.0.0.9").to_s.should eq("10.0.0.1 - 10.0.0.9")
    PF::Address.parse("<blocklist>").to_s.should eq("<blocklist>")
    PF::Address.parse("(em0)").to_s.should eq("(em0)")
    PF::Address.parse("(em0:network)").interface_flags.network?.should be_true
    PF::Address.parse("(em0:network:0)").to_s.should eq("(em0:network:0)")
    PF::Address.parse("no-route").kind.no_route?.should be_true
    PF::Address.parse(:urpf_failed).to_s.should eq("urpf-failed")

    negated = PF::Address.parse("! 10.0.0.0/8")
    negated.negated?.should be_true
    negated.to_s.should eq("! 10.0.0.0/8")
    negated.positive.negated?.should be_false
    PF::Address.parse("!<t>").to_s.should eq("! <t>")
  end

  it "refuses what pfctl would resolve or reject" do
    expect_raises(ArgumentError, /write interface addresses as "\(em0\)"/) { PF::Address.parse("em0") }
    expect_raises(ArgumentError, /invalid address/) { PF::Address.parse("10.0.0.300") }
    expect_raises(ArgumentError, /out of range/) { PF::Address.parse("10.0.0.0/33") }
    expect_raises(ArgumentError, /mixes/) { PF::Address.parse("10.0.0.1 - ::1") }
    expect_raises(ArgumentError, /bad modifier/) { PF::Address.parse("(em0:bogus)") }
    expect_raises(ArgumentError, /illegal combination/) { PF::Address.parse("(em0:network:peer)") }
    expect_raises(ArgumentError, /invalid table name/) { PF::Address.parse("<>") }
  end

  it "puts interface and table names into the kernel's address union" do
    union = PF::Address.parse("(em0)").union_bytes(PF::Family::Inet)
    String.new(union[0, 3]).should eq("em0")
    union[16, 4].should eq(Bytes[255, 255, 255, 255])
    union[20, 12].all?(&.zero?).should be_true
    PF::Address.parse("(em0)").union_bytes(PF::Family::Unspec)[16, 16].all?(&.==(255)).should be_true
    String.new(PF::Address.parse("<abcdefghijklmnopqrstuvwxyz>").union_bytes(PF::Family::Unspec)[0, 26]).should eq("abcdefghijklmnopqrstuvwxyz")
  end

  it "round-trips through the kernel's pf_addr_wrap nvlist" do
    %w[any 10.0.0.0/8 2001:db8::1 <tbl> (em0:broadcast) no-route urpf-failed].each do |text|
      address = PF::Address.parse(text)
      builder = FreeBSD::NVList::Builder.new
      address.to_wrap_nv(builder, address.family)
      decoded = PF::Address.from_wrap_nv(FreeBSD::NVList::PullParser.new(builder.to_unsafe), address.family)
      decoded.should eq(address)
      decoded.to_s.should eq(address.to_s)
      builder.close
    end
  end
end

describe PF::Port do
  it "parses the pf.conf port forms" do
    PF::Port.parse(22).should eq(PF::Port.new(PF::Port::Op::Equal, 22_u16))
    PF::Port.parse("ssh").low.should eq(22)
    PF::Port.parse("domain", "udp").low.should eq(53)
    PF::Port.parse("6000:6010").should eq(PF::Port.new(PF::Port::Op::Range, 6000_u16, 6010_u16))
    PF::Port.parse(6000..6010).should eq(PF::Port.new(PF::Port::Op::Range, 6000_u16, 6010_u16))
    PF::Port.parse(6000...6010).high.should eq(6009)
    PF::Port.parse("> 1023").should eq(PF::Port.new(PF::Port::Op::Greater, 1023_u16))
    PF::Port.parse("!=80").op.not_equal?.should be_true
    PF::Port.parse("1 >< 1024").op.inside?.should be_true
    PF::Port.parse("1<>1024").op.outside?.should be_true
    PF::Port.parse("1024:*").high.should eq(65535)
    expect_raises(ArgumentError, /unknown port/) { PF::Port.parse("no-such-service") }
    expect_raises(ArgumentError, /out of range/) { PF::Port.parse(70000) }
  end

  it "prints like pfctl, with service names for = and !=" do
    PF::Port.parse(22).to_s.should eq("port = ssh")
    String.build { |io| PF::Port.parse(22).format(io, "tcp", true) }.should eq("port = 22")
    PF::Port.parse(12345).to_s.should eq("port = 12345")
    PF::Port.parse("6000:6010").to_s.should eq("port 6000:6010")
    PF::Port.parse("> 1023").to_s.should eq("port > 1023")
    PF::Port.parse("1 >< 1024").to_s.should eq("port 1 >< 1024")
  end

  it "keeps network byte order for the kernel" do
    PF::Port.htons(22_u16).should eq(0x1600_u16)
    PF::Port.ntohs(0x1600_u16).should eq(22_u16)
  end
end

describe PF::TableAddress do
  it "parses hosts and networks" do
    PF::TableAddress.parse("192.0.2.1").host?.should be_true
    PF::TableAddress.parse("192.0.2.1").to_s.should eq("192.0.2.1")
    PF::TableAddress.parse("10.0.0.0/8").to_s.should eq("10.0.0.0/8")
    PF::TableAddress.parse("!10.1.0.0/16").to_s.should eq("!10.1.0.0/16")
    PF::TableAddress.parse("2001:db8::/32").family.inet6?.should be_true
    entry = PF::TableAddress.parse("10.0.0.0/8")
    PF::TableAddress.from_c(entry.to_c).should eq(entry)
    expect_raises(ArgumentError) { PF::TableAddress.parse("10.0.0.0/40") }
  end
end
