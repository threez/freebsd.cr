require "./spec_helper"
require "socket"

# An IPv4/UDP packet (header checksum set, UDP checksum 0).
private def ipv4_udp(src : String, dst : String, sport : Int, dport : Int, payload : String) : Bytes
  total = 20 + 8 + payload.bytesize
  packet = Bytes.new(total)
  packet[0] = 0x45_u8
  IO::ByteFormat::BigEndian.encode(total.to_u16, packet[2, 2])
  packet[8] = 64_u8
  packet[9] = 17_u8
  packet[12, 4].copy_from(Socket::IPAddress.new(src, 0).address.split('.').map(&.to_u8).to_unsafe, 4)
  packet[16, 4].copy_from(Socket::IPAddress.new(dst, 0).address.split('.').map(&.to_u8).to_unsafe, 4)
  sum = 0_u32
  10.times { |i| sum += IO::ByteFormat::BigEndian.decode(UInt16, packet[i * 2, 2]) }
  while sum > 0xffff
    sum = (sum & 0xffff) + (sum >> 16)
  end
  IO::ByteFormat::BigEndian.encode((~sum).to_u16!, packet[10, 2])
  IO::ByteFormat::BigEndian.encode(sport.to_u16, packet[20, 2])
  IO::ByteFormat::BigEndian.encode(dport.to_u16, packet[22, 2])
  IO::ByteFormat::BigEndian.encode((8 + payload.bytesize).to_u16, packet[24, 2])
  packet[28, payload.bytesize].copy_from(payload.to_slice)
  packet
end

private def ip_at(packet : Bytes, offset : Int) : String
  packet[offset, 4].join('.')
end

# Root-only (CI): packets through data hooks, with ng_echo, ng_vlan,
# ng_nat and ng_ksocket, all in throw-away graphs.
describe FreeBSD::Netgraph::DataHook do
  it "sends and receives packets through an echo node" do
    pending!("requires root") unless NETGRAPH_ROOT
    hook, echo = FreeBSD::Netgraph::DataHook.mkpeer("echo", "in")
    begin
      echo.type.should eq("echo")
      hook.peer.should eq(echo)
      hook.node.type.should eq("socket")
      hook.receive(10.milliseconds).should be_nil
      hook.send("hello netgraph")
      String.new(hook.receive(2.seconds) || fail "no echo").should eq("hello netgraph")
    ensure
      hook.close
    end
    hook.closed?.should be_true
    hook.receive.should be_nil
    echo.exists?.should be_false # gone with its last hook
  end
end

describe FreeBSD::Netgraph::Vlan do
  it "tags frames going downstream and untags those coming up" do
    pending!("requires root") unless NETGRAPH_ROOT
    trunk, node = FreeBSD::Netgraph::DataHook.mkpeer("vlan", "downstream")
    vlan = FreeBSD::Netgraph::Vlan.new(node)
    access = FreeBSD::Netgraph::DataHook.connect(vlan.path, "v10")
    begin
      vlan.add_filter(10, "v10")
      vlan.filters.should eq({"v10" => 10_u16})
      ngcmd("ngctl", "msg", vlan.path, "gettable").should contain("vid=10")

      frame = Bytes.new(60)
      frame[0, 6].fill(0xff_u8)                      # broadcast
      frame[6, 6].copy_from(Bytes[2, 0, 0, 0, 0, 1]) # source
      frame[12] = 0x08_u8                            # IPv4
      access.send(frame)
      tagged = trunk.receive(2.seconds) || fail "no tagged frame"
      IO::ByteFormat::BigEndian.decode(UInt16, tagged[12, 2]).should eq(0x8100)
      (IO::ByteFormat::BigEndian.decode(UInt16, tagged[14, 2]) & 0x0fff).should eq(10)

      trunk.send(tagged)
      untagged = access.receive(2.seconds) || fail "no untagged frame"
      untagged[12].should eq(0x08_u8)
      untagged.size.should eq(tagged.size - 4)

      vlan.remove_filter("v10")
      vlan.filters.should be_empty
      expect_raises(FreeBSD::Netgraph::InvalidError) { vlan.add_filter(4095, "v10") }
    ensure
      access.close
      trunk.close
    end
  end

  it "adds eifaces for VLANs and removes them with the node" do
    pending!("requires root") unless NETGRAPH_ROOT
    hook, node = FreeBSD::Netgraph::DataHook.mkpeer("vlan", "downstream")
    vlan = FreeBSD::Netgraph::Vlan.new(node)
    begin
      ifname = vlan.add_eiface(20, "crvl#{Process.pid % 10000}")
      FreeBSD::Net.interface?(ifname).should_not be_nil
      vlan.filters.should eq({"vlan20" => 20_u16})
      vlan.destroy
      FreeBSD::Net.interface?(ifname).should be_nil
    ensure
      hook.close
    end
  end
end

describe FreeBSD::Netgraph::Nat do
  it "translates the source of outgoing packets and keeps redirects" do
    pending!("requires root") unless NETGRAPH_ROOT
    inside, node = FreeBSD::Netgraph::DataHook.mkpeer("nat", "in")
    nat = FreeBSD::Netgraph::Nat.new(node)
    outside = FreeBSD::Netgraph::DataHook.connect(nat.path, "out")
    begin
      nat.alias_address = "198.51.100.1"
      nat.mode = FreeBSD::Netgraph::Nat::Mode::SamePorts
      # ng_nat aliases what arrives on `out` (outgoing traffic) and passes
      # it on through `in`; replies take the opposite way.
      outside.send(ipv4_udp("10.0.0.5", "192.0.2.9", 4000, 53, "query"))
      packet = inside.receive(2.seconds) || fail "nothing left the nat"
      ip_at(packet, 12).should eq("198.51.100.1")
      ip_at(packet, 16).should eq("192.0.2.9")

      id = nat.redirect_port(:tcp, "10.0.0.5", 80, alias_port: 8080, description: "web")
      nat.redirects.map { |r| {r.id, r.local_address, r.local_port, r.alias_port, r.proto, r.description} }
        .should eq([{id, "10.0.0.5", 80_u16, 8080_u16, 6_u16, "web"}])
      second = nat.redirect_address("10.0.0.6", "198.51.100.2")
      nat.redirects.size.should eq(2)
      by_address = nat.redirects.find! { |r| r.id == second }
      by_address.address?.should be_true
      {by_address.local_address, by_address.alias_address}.should eq({"10.0.0.6", "198.51.100.2"})
      nat.delete_redirect(id)
      nat.delete_redirect(second)
      nat.redirects.should be_empty
      nat.info.keys.should contain("udpLinkCount")
      expect_raises(FreeBSD::Netgraph::InvalidError) { nat.alias_address = "2001:db8::1" }
    ensure
      outside.close
      inside.close
    end
  end
end

describe FreeBSD::Netgraph::KSocket do
  it "sends and receives UDP through a kernel socket node" do
    pending!("requires root") unless NETGRAPH_ROOT
    server = UDPSocket.new
    server.bind("127.0.0.1", 0)
    hook, ksocket = FreeBSD::Netgraph::KSocket.open(:inet, :dgram, :udp)
    begin
      ksocket.node.type.should eq("ksocket")
      ksocket.bind("127.0.0.1", 0)
      ksocket.connect("127.0.0.1", server.local_address.port)
      local = ksocket.local_address || fail "ksocket not bound"
      local[0].should eq("127.0.0.1")
      ksocket.remote_address.should eq({"127.0.0.1", server.local_address.port.to_u16})

      hook.send("ping")
      server.read_timeout = 2.seconds
      message, sender = server.receive
      message.should eq("ping")
      sender.port.should eq(local[1])

      server.send("pong", to: sender)
      String.new(hook.receive(2.seconds) || fail "no reply").should eq("pong")
    ensure
      hook.close
      server.close
    end
    ksocket.exists?.should be_false
  end
end
