require "./spec_helper"
require "../../src/freebsd/dummynet"

# Root-only (CI): real packets. pf is enabled with a main rule set that
# only calls this run's anchors; the test rules there match TCP to
# 127.0.0.1 on lo0 only, so nothing else (the CI VM's ssh) is affected.
private def with_pf_running(&)
  pending!("the main rule set is not empty; not touching it") unless FreeBSD::PF.rules("").empty?
  was_running = FreeBSD::PF.running?
  FreeBSD::PF.load { anchor "#{PF_TEST_ANCHOR}/*" }
  FreeBSD::PF.enable
  begin
    yield
  ensure
    FreeBSD::PF.flush("", main: true)
    FreeBSD::PF.disable unless was_running
  end
end

private def connect(port : Int32) : Bool
  TCPSocket.new("127.0.0.1", port, connect_timeout: 2.seconds).close
  true
rescue Socket::ConnectError | IO::TimeoutError
  false
end

describe "FreeBSD::PF traffic (root)" do
  it "filters packets, keeps states and kills them" do
    pending!("requires root") unless PF_ROOT
    server = TCPServer.new("127.0.0.1", 0)
    blocked = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.port
    blocked_port = blocked.local_address.port
    accepted = Channel(TCPSocket).new(4)
    spawn do
      while client = server.accept?
        accepted.send(client)
      end
    end
    spawn do
      while client = blocked.accept?
        client.close
      end
    end
    anchor = test_anchor("traffic")
    begin
      with_pf_running do
        FreeBSD::PF.load(anchor: anchor) do
          block :in, policy: :return_rst, quick: true, on: "lo0", proto: :tcp, to: "127.0.0.1", port: blocked_port, label: "crpf-block"
          pass :in, quick: true, on: "lo0", proto: :tcp, to: "127.0.0.1", port: port, label: "crpf-pass"
        end

        connect(blocked_port).should be_false
        client = TCPSocket.new("127.0.0.1", port, connect_timeout: 2.seconds)
        peer = accepted.receive
        client << "ping"
        client.flush

        rules = FreeBSD::PF.rules(anchor)
        block_rule = rules.find! { |r| r.labels == ["crpf-block"] }
        pass_rule = rules.find! { |r| r.labels == ["crpf-pass"] }
        block_rule.evaluations.should be > 0
        block_rule.packets[0].should be > 0
        pass_rule.states_current.should eq(1)
        pass_rule.states_total.should be >= 1

        # States float by default: they belong to the interface "all".
        states = FreeBSD::PF.states(interface: "all", proto: :tcp)
        state = states.find { |s| s.destination.port == port } || fail "no state for port #{port} in #{states.map(&.to_s)}"
        state.interface.should eq("all")
        state.direction.in?.should be_true
        state.proto_name.should eq("tcp")
        state.destination.ip.should eq("127.0.0.1")
        state.source.port.should eq(client.local_address.port)
        state.state_names.should match(/ESTABLISHED/)
        state.packets[0].should be > 0
        state.translated?.should be_false
        state.rule.should eq(pass_rule.nr)
        pfcmd("pfctl", "-ss").should contain("127.0.0.1:#{port}")
        FreeBSD::PF.states(address: "127.0.0.1").map(&.id).should contain(state.id)
        FreeBSD::PF.states(family: FreeBSD::PF::Family::Inet6).map(&.id).should_not contain(state.id)

        FreeBSD::PF.kill_states(label: "crpf-pass").should eq(1)
        FreeBSD::PF.states.none? { |s| s.destination.port == port }.should be_true

        # A new connection makes a new state; kill it by address and port,
        # then by id.
        second = TCPSocket.new("127.0.0.1", port, connect_timeout: 2.seconds)
        accepted.receive.close
        FreeBSD::PF.kill_states(to: "127.0.0.1", proto: :tcp, port: port).should eq(1)
        third = TCPSocket.new("127.0.0.1", port, connect_timeout: 2.seconds)
        accepted.receive.close
        fresh = FreeBSD::PF.states.find! { |s| s.destination.port == port }
        fresh.kill.should eq(1)
        FreeBSD::PF.clear_states(interface: "lo0").should be >= 0
        [client, second, third, peer].each(&.close)
      end
    ensure
      server.close
      blocked.close
      FreeBSD::PF.flush(anchor) rescue nil
    end
  end

  it "redirects with rdr-to on a pass rule and tracks sources" do
    pending!("requires root") unless PF_ROOT
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.port
    # A port nothing listens on; rdr-to sends its connections to the server.
    spare = TCPServer.new("127.0.0.1", 0)
    redirected_port = spare.local_address.port
    spare.close
    accepted = Channel(TCPSocket).new(4)
    spawn do
      while client = server.accept?
        accepted.send(client)
      end
    end
    anchor = test_anchor("rdrto")
    begin
      with_pf_running do
        FreeBSD::PF.load(anchor: anchor) do
          pass :in, quick: true, on: "lo0", family: :inet, proto: :tcp, to: "127.0.0.1", port: redirected_port,
            rdr_to: "127.0.0.1", rdr_port: port, max_src_states: 10, source_track: :rule, label: "crpf-rdr"
        end
        rule = FreeBSD::PF.rules(anchor).first
        rule.rdr_pool.addresses.map(&.address.to_s).should eq(["127.0.0.1"])
        rule.to_s.should contain("rdr-to 127.0.0.1 port #{port}")

        client = TCPSocket.new("127.0.0.1", redirected_port, connect_timeout: 2.seconds)
        peer = select
        when connection = accepted.receive
          connection
        when timeout(5.seconds)
          fail "the redirected connection did not reach the server"
        end
        state = FreeBSD::PF.states(proto: :tcp).find! { |s| s.stack_destination.port == redirected_port || s.destination.port == redirected_port }
        state.translated?.should be_true

        nodes = FreeBSD::PF.source_nodes
        node = nodes.find { |n| n.address == "127.0.0.1" } || fail "no source node in #{nodes.map(&.to_s)}"
        node.kind.limit?.should be_true
        node.states.should eq(1)
        node.rule.should eq(rule.nr)
        pfcmd("pfctl", "-sS").should contain("127.0.0.1")
        FreeBSD::PF.kill_source_nodes("127.0.0.1").should be >= 1
        FreeBSD::PF.source_nodes.none? { |n| n.address == "127.0.0.1" && n.kind.limit? }.should be_true
        [client, peer].each(&.close)
        FreeBSD::PF.clear_states(interface: "lo0")
        FreeBSD::PF.clear_source_nodes
      end
    ensure
      server.close
      FreeBSD::PF.flush(anchor) rescue nil
    end
  end

  it "shapes traffic with a dummynet pipe (dnpipe)" do
    pending!("requires root") unless PF_ROOT
    Process.run("/sbin/kldload", ["-n", "dummynet"])
    pending!("dummynet.ko did not load") unless FreeBSD::Dummynet.available?
    number = 60100 + Random.rand(100)
    FreeBSD::Dummynet.configure_pipe(number, delay: 300.milliseconds)
    server = TCPServer.new("127.0.0.1", 0)
    port = server.local_address.port
    spawn do
      while client = server.accept?
        client.close
      end
    end
    anchor = test_anchor("dnpipe")
    begin
      with_pf_running do
        FreeBSD::PF.load(anchor: anchor) do
          pass :in, quick: true, on: "lo0", proto: :tcp, to: "127.0.0.1", port: port, dnpipe: number, label: "crpf-dn"
        end
        FreeBSD::PF.rules(anchor).first.dummynet.should eq(FreeBSD::PF::DummynetTarget.pipe(number))
        started = Time.instant
        TCPSocket.new("127.0.0.1", port, connect_timeout: 5.seconds).close
        # The SYN waits in the pipe for its delay.
        (Time.instant - started).should be >= 250.milliseconds
        pipe = FreeBSD::Dummynet.pipe(number)
        pipe.flows.sum(&.packets).should be > 0
        pipe.flows.sum(&.bytes).should be > 0
      end
    ensure
      server.close
      FreeBSD::PF.flush(anchor) rescue nil
      FreeBSD::Dummynet.delete_pipe(number) rescue nil
    end
  end
end
