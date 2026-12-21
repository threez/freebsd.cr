require "./spec_helper"

# Root-only (CI): throw-away graphs, cross-checked against ngctl(8).
describe "FreeBSD::Netgraph (root)" do
  it "lists nodes like ngctl" do
    pending!("requires root") unless NETGRAPH_ROOT
    own = FreeBSD::Netgraph.node(".")
    own.type.should eq("socket")
    ids = FreeBSD::Netgraph.nodes.map(&.id)
    ids.should contain(own.id)
    ngcmd("ngctl", "list").should match(/Type: socket/)
  end

  it "gives up on a message that is never answered and keeps the control socket close-on-exec" do
    pending!("requires root") unless NETGRAPH_ROOT
    socket = FreeBSD::Netgraph.socket
    socket.control.should be >= 0
    {socket.control, socket.data}.each do |fd|
      LibC.fcntl(fd, LibC::F_GETFD).&(LibC::FD_CLOEXEC).should eq(LibC::FD_CLOEXEC)
    end
    hub = FreeBSD::Netgraph.create("hub", "crtmp", "a")
    begin
      socket.reply_timeout = 1.second
      started = Time.utc
      # "setpersistent" produces no reply: waiting for one must time out.
      expect_raises(FreeBSD::Netgraph::Error) { hub.msg("setpersistent", reply: true) }
      (Time.utc - started).should be < 10.seconds
    ensure
      socket.reply_timeout = 30.seconds
      FreeBSD::Netgraph.release("crtmp")
    end
  end

  it "makes, names, connects and shuts down nodes" do
    pending!("requires root") unless NETGRAPH_ROOT
    hub = FreeBSD::Netgraph.create("hub", "crtmp", "a")
    hub.type.should eq("hub")
    name = ng_name("hub")
    hub.name = name
    hub.name.should eq(name)
    FreeBSD::Netgraph.exists?("#{name}:").should be_true
    second = hub.mkpeer("hub", "b", "x")
    second.type.should eq("hub")
    hub.hooks.map(&.name).sort!.should eq(["a", "b"])
    hub.hook?("b").try(&.peer_hook).should eq("x")
    hub.peer("b").should eq(second)
    second.connect("y", hub, "c")
    hub.hooks.map(&.name).sort!.should eq(["a", "b", "c"])
    text = ngcmd("ngctl", "show", "#{name}:")
    text.should contain("Name: #{name}")
    text.should match(/c\s+\S+\s+hub\s+\S+\s+y/)
    hub.rmhook("c")
    hub.hook?("c").should be_nil
    second.shutdown
    FreeBSD::Netgraph.release("crtmp") # the last hook: the hub goes away
    FreeBSD::Netgraph.exists?("#{name}:").should be_false
    FreeBSD::Netgraph.node?("#{name}:").should be_nil
    expect_raises(FreeBSD::Netgraph::NotFoundError) { FreeBSD::Netgraph.node("#{name}:") }
    expect_raises(FreeBSD::Netgraph::Error) { FreeBSD::Netgraph.create("no_such_node_type") }
  end

  it "connects two eifaces back to back (the netgraph epair)" do
    pending!("requires root") unless NETGRAPH_ROOT
    first, second = FreeBSD::Netgraph.eiface_pair
    begin
      FreeBSD::Net.exists?(first).should be_true
      FreeBSD::Net.exists?(second).should be_true
      FreeBSD::Netgraph.eiface_peer(first).should eq(second)
      FreeBSD::Netgraph.eiface_peer(second).should eq(first)
      node = FreeBSD::Netgraph.nodes.find { |candidate| candidate.type == "eiface" && FreeBSD::Netgraph.eiface_name(candidate) == first } || fail "no node for #{first}"
      node.hooks.map { |hook| {hook.name, hook.peer.type, hook.peer_hook} }.should eq([{"ether", "eiface", "ether"}])
      ngcmd("ngctl", "show", node.path).should match(/ether\s+\S+\s+eiface\s+\S+\s+ether/)
      renamed = FreeBSD::Netgraph.eiface_pair({"crpa#{Process.pid % 10000}", "crpb#{Process.pid % 10000}"})
      renamed.should eq({"crpa#{Process.pid % 10000}", "crpb#{Process.pid % 10000}"})
      FreeBSD::Netgraph.destroy_eiface_pair(renamed[1])
      FreeBSD::Net.exists?(renamed[0]).should be_false
    ensure
      FreeBSD::Netgraph.destroy_eiface_pair(first) rescue nil
    end
    FreeBSD::Net.exists?(first).should be_false
    FreeBSD::Net.exists?(second).should be_false
    expect_raises(FreeBSD::Netgraph::NotFoundError) { FreeBSD::Netgraph.destroy_eiface_pair(first) }
  end

  it "builds a bridge with eifaces and an uplink" do
    pending!("requires root") unless NETGRAPH_ROOT
    host_side, _other = FreeBSD::Net.epair
    names = [] of String
    name = ng_name("br")
    bridge = FreeBSD::Netgraph::Bridge.create(name) do
      eiface
      eiface "crng#{Process.pid % 10000}"
      uplink host_side.name
    end
    begin
      bridge.name.should eq(name)
      bridge.path.should eq("#{name}:")
      FreeBSD::Netgraph::Bridge.find(name).try(&.node).should eq(bridge.node)
      bridge.eifaces.size.should eq(2)
      bridge.eifaces.should contain("crng#{Process.pid % 10000}")
      bridge.eifaces.each { |ifname| FreeBSD::Net.exists?(ifname).should be_true }
      bridge.uplinks.should eq([host_side.name])
      bridge.links.size.should eq(4) # two eifaces, lower and upper
      text = ngcmd("ngctl", "show", "#{name}:")
      text.should contain("eiface")
      text.should match(/#{host_side.name}\s+ether\s+\S+\s+lower/)
      text.should match(/#{host_side.name}\s+ether\s+\S+\s+upper/)
      ngcmd("ifconfig", host_side.name).should contain("PROMISC")
      bridge.free_link.should eq("link4")
      # ng_parse leaves zero counters out: an idle link reports "{}"
      bridge.stats(bridge.links.first.name).should start_with("{")
      bridge.node.msg("getconfig").should_not be_nil
      bridge.reset

      extra = bridge.add_eiface
      bridge.eifaces.should contain(extra)
      bridge.remove_eiface(extra)
      FreeBSD::Net.exists?(extra).should be_false
      bridge.detach(host_side.name)
      bridge.uplinks.should be_empty
      ngcmd("ifconfig", host_side.name).should_not contain("PROMISC")

      standalone = FreeBSD::Netgraph.create_eiface
      FreeBSD::Net.exists?(standalone).should be_true
      FreeBSD::Netgraph.destroy_eiface(standalone)
      FreeBSD::Net.exists?(standalone).should be_false
      expect_raises(FreeBSD::Netgraph::ExistsError) { FreeBSD::Netgraph::Bridge.create(name) }
    ensure
      names = (bridge.eifaces rescue names)
      bridge.destroy
      host_side.destroy rescue nil
    end
    FreeBSD::Netgraph.exists?("#{name}:").should be_false
    names.each { |ifname| FreeBSD::Net.exists?(ifname).should be_false }
  end
end
