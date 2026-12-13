require "./spec_helper"

# Works without root: rtnetlink lists interfaces and addresses for anyone.
describe "FreeBSD::Net reading interfaces" do
  it "lists the interfaces ifconfig lists" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    names = FreeBSD::Net.interfaces.map(&.name)
    names.sort.should eq(netcmd("ifconfig", "-l").split.sort!)
  end

  it "reads lo0 like ifconfig" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    lo = FreeBSD::Net.interface("lo0")
    lo.loopback?.should be_true
    lo.up?.should be_true
    lo.kind.should eq("lo")
    lo.index.should be > 0
    text = netcmd("ifconfig", "lo0")
    text.should contain("mtu #{lo.mtu}")
    lo.addresses.map(&.to_s).should contain("127.0.0.1/8")
    lo.addresses.map(&.ip).should contain("::1")
    FreeBSD::Net.exists?("lo0").should be_true
    FreeBSD::Net.interface?("nonexistent0").should be_nil
    expect_raises(FreeBSD::Net::NotFoundError) { FreeBSD::Net.interface("nonexistent0") }
    lo.reload.name.should eq("lo0")
  end

  it "reads the addresses of every interface" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    FreeBSD::Net.interfaces.each do |iface|
      text = netcmd("ifconfig", iface.name)
      iface.addresses.reject(&.inet6?).each { |address| text.should contain("inet #{address.ip} ") }
      iface.mac.try { |mac| text.should contain(mac.to_s) } if text.includes?("ether ")
    end
  end
end

describe FreeBSD::Net::IPAddress do
  it "parses and prints addresses with prefixes" do
    FreeBSD::Net::IPAddress.parse("192.0.2.1/24").to_s.should eq("192.0.2.1/24")
    FreeBSD::Net::IPAddress.parse("192.0.2.1").prefix.should eq(32)
    FreeBSD::Net::IPAddress.parse("2001:db8::1/64").inet6?.should be_true
    FreeBSD::Net::IPAddress.parse("2001:db8::1").to_s.should eq("2001:db8::1/128")
    expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::IPAddress.parse("192.0.2.300/24") }
    expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::IPAddress.parse("192.0.2.1/33") }
  end
end

describe FreeBSD::Net::MACAddress do
  it "parses and prints MAC addresses" do
    FreeBSD::Net::MACAddress.parse("2:0:0:0:0:1").to_s.should eq("02:00:00:00:00:01")
    expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::MACAddress.parse("02:00:00:00:00") }
    expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::MACAddress.parse("zz:00:00:00:00:01") }
  end
end

describe FreeBSD::Net::Spec do
  it "refuses bad settings before anything changes" do
    spec = FreeBSD::Net::Spec.new
    expect_raises(FreeBSD::Net::InvalidError) { spec.name("a_name_that_is_too_long") }
    expect_raises(FreeBSD::Net::InvalidError) { spec.mtu(0) }
    expect_raises(FreeBSD::Net::InvalidError) { spec.mac("nope") }
    expect_raises(FreeBSD::Net::InvalidError) { spec.address("10.0.0.0/99") }
    expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net.create(:vlan) }
    expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net.create(:epair) }
    expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net.create("Bad Kind") }
  end
end

describe FreeBSD::Netlink do
  it "encodes and parses attributes" do
    io = IO::Memory.new
    FreeBSD::Netlink.attr_string(io, 3, "abc")
    FreeBSD::Netlink.attr_u32(io, 4, 1500_u32)
    FreeBSD::Netlink.nested(io, 18) { |inner| FreeBSD::Netlink.attr_u16(inner, 1, 7_u16) }
    attrs = FreeBSD::Netlink.parse_attrs(io.to_slice)
    attrs.map(&.type).should eq([3_u16, 4_u16, 18_u16])
    attrs[0].string.should eq("abc")
    attrs[1].u32.should eq(1500)
    attrs[2].nested.first.u16.should eq(7)
    io.size.should eq(8 + 8 + 12)
  end
end
