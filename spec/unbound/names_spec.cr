require "./spec_helper"

private alias U = FreeBSD::Unbound

describe "FreeBSD::Unbound reverse names" do
  it "reverses IPv4 addresses" do
    U.reverse_name("10.0.0.5").should eq("5.0.0.10.in-addr.arpa")
    U.reverse_name("192.168.1.200").should eq("200.1.168.192.in-addr.arpa")
  end

  it "expands IPv6 addresses to nibbles" do
    U.reverse_name("::1").should eq("1.#{"0." * 31}ip6.arpa")
    U.reverse_name("2001:db8::567:89ab").should eq("b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")
  end

  it "rejects what is not an address" do
    ["", "1.2.3", "1.2.3.4.5", "256.1.1.1", "host", "1.2.3.4/24", "1.2.3.4 "].each do |text|
      expect_raises(U::InvalidError) { U.reverse_name(text) }
    end
  end

  it "derives PTR zones on octet and nibble boundaries" do
    U.ptr_zone("10.0.0.0/24").should eq("0.0.10.in-addr.arpa")
    U.ptr_zone("172.16.0.0/16").should eq("16.172.in-addr.arpa")
    U.ptr_zone("10.0.0.0/8").should eq("10.in-addr.arpa")
    U.ptr_zone("0.0.0.0/0").should eq("in-addr.arpa")
    U.ptr_zone("10.1.2.3/32").should eq("3.2.1.10.in-addr.arpa")
    U.ptr_zone("fd00:1::/32").should eq("1.0.0.0.0.0.d.f.ip6.arpa")
    U.ptr_zone("2001:db8::/48").should eq("0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa")
    U.ptr_zone("::/0").should eq("ip6.arpa")
  end

  it "refuses classless and malformed networks" do
    ["10.0.0.0/25", "10.0.0.0/33", "10.0.0.0", "10.0.0.0/x", "fd00::/33", "fd00::/129", "nope/24"].each do |cidr|
      expect_raises(U::InvalidError) { U.ptr_zone(cidr) }
    end
  end
end
