require "./spec_helper"

describe "FreeBSD::Net bridge settings" do
  it "checks STP and member values against bridgestp(4)'s limits" do
    spec = FreeBSD::Net::Spec.new
    spec.stp(:rstp, priority: 4096, hello_time: 2, forward_delay: 15, max_age: 20, hold_count: 6)
    spec.cache(size: 500, timeout: 600)
    settings = spec.bridge_settings || fail "no settings"
    settings[:protocol].should eq(FreeBSD::Net::StpProtocol::Rstp)
    settings[:priority].should eq(4096)
    settings[:cache_size].should eq(500)

    expect_raises(FreeBSD::Net::InvalidError, /priority must be 0..61440 in steps of 4096/) { spec.stp(priority: 1000) }
    expect_raises(FreeBSD::Net::InvalidError, /hello_time/) { spec.stp(hello_time: 3) }
    expect_raises(FreeBSD::Net::InvalidError, /forward_delay/) { spec.stp(forward_delay: 2) }
    expect_raises(FreeBSD::Net::InvalidError, /max_age/) { spec.stp(max_age: 50) }
    expect_raises(FreeBSD::Net::InvalidError, /hold_count/) { spec.stp(hold_count: 0) }
    expect_raises(FreeBSD::Net::InvalidError, /STP protocol/) { spec.stp(:mstp) }
    expect_raises(FreeBSD::Net::InvalidError, /member priority must be 0..240 in steps of 16/) { spec.member("tap0", priority: 100) }
    expect_raises(FreeBSD::Net::InvalidError, /path_cost/) { spec.member("tap0", path_cost: 300_000_000) }

    spec.member("tap0", stp: true, edge: true, priority: 64)
    spec.add_members.should eq(["tap0"])
    spec.member_settings["tap0"][:priority].should eq(64)
    spec.configure_member("tap1", learning: false)
    spec.add_members.should eq(["tap0"])
    spec.member_settings["tap1"][:learning].should be_false
  end

  it "decodes bridge ids" do
    FreeBSD::Net::Bridge.mac(0x8000_589c_fc10_1e6d_u64).to_s.should eq("58:9c:fc:10:1e:6d")
  end
end

{% if flag?(:freebsd) %}
  describe FreeBSD::Net::BridgeVlan do
    it "fills the request's VLAN bitset in place" do
      request = LibNet::IfbifVlanReq.new
      FreeBSD::Net::BridgeVlan.fill(pointerof(request), [1, 20..22, 64, 4094].flat_map { |v| v.is_a?(Range) ? v.to_a : [v] })
      ids = [] of Int32
      request.set.each_with_index { |word, index| 64.times { |bit| ids << index * 64 + bit if word.bit(bit) == 1 } }
      ids.should eq([1, 20, 21, 22, 64, 4094])
      expect_raises(FreeBSD::Net::InvalidError) { FreeBSD::Net::BridgeVlan.fill(pointerof(request), [4095]) }
    end
  end
{% end %}
