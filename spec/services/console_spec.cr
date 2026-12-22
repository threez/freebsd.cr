require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/console"

private alias CSvc = FreeBSD::Services::Console
private alias CApi = FreeBSD::Services::Console::Api

private def console_client(policy : CSvc::Policy) : CApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "console", limits: limits, dispatcher: CSvc::Server.new(policy)).start
  CApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "console", local: "main", limits: limits).start)
end

# The guest side of a console: a stream socket pair; the other end goes to the service.
private def with_guest(&)
  guest, device = UNIXSocket.pair
  log = File.tempfile("console_log")
  device_fd = IO::FileDescriptor.new(FreeBSD::Privsep.dup_fd(device.fd), blocking: true) # our own copies: the finalizers close them
  log_fd = IO::FileDescriptor.new(FreeBSD::Privsep.dup_fd(log.fd), blocking: true)
  device.close
  begin
    yield guest, device_fd, log_fd, log.path
  ensure
    guest.close
    device_fd.close
    log_fd.close
    log.close
    log.delete
  end
end

private def eventually(timeout : Time::Span = 2.seconds, &)
  deadline = Time.instant + timeout
  until yield
    raise "condition not met within #{timeout}" if Time.instant >= deadline
    sleep 10.milliseconds
  end
end

describe FreeBSD::Services::Console do
  describe CSvc::Ring do
    it "keeps the newest bytes and counts all" do
      ring = CSvc::Ring.new(4)
      ring.write("ab".to_slice)
      String.new(ring.to_slice).should eq("ab")
      ring.write("cdef".to_slice)
      String.new(ring.to_slice).should eq("cdef")
      ring.write("0123456789".to_slice) # larger than the ring
      String.new(ring.to_slice).should eq("6789")
      ring.total.should eq(16)
      String.new(ring.tail(2)).should eq("89")
      String.new(ring.since(14)).should eq("89")
      String.new(ring.since(100)).should eq("")
    end
  end

  describe CSvc::Stripper do
    it "removes CSI, OSC and lone escape sequences" do
      raw = "\e[1;31mred\e[0m \e]0;window title\a\e]2;x\e\\ok\e(B\eM\r\n\e[2J\e[Hdone\x00\x07"
      CSvc::Stripper.strip(raw.to_slice).should eq("red ok\r\ndone")
    end

    it "normalizes line ends and blank-line runs on request" do
      raw = "a\r\nb\rc\r\n\r\n\r\n\r\nd".to_slice
      CSvc::Stripper.strip(raw, normalize: true).should eq("a\nb\nc\n\nd")
      CSvc::Stripper.strip(raw).should contain("\r\n")
    end

    it "keeps text and tabs, survives invalid UTF-8 and cut escapes" do
      CSvc::Stripper.strip("a\tb\xFFc".to_slice).should eq("a\tb�c")
      CSvc::Stripper.strip(Bytes.empty).should eq("")
      CSvc::Stripper.strip("\e".to_slice).should eq("")
      CSvc::Stripper.strip("\e[31".to_slice).should eq("")
    end
  end

  describe CSvc::Policy do
    it "checks names and typed lengths" do
      policy = CSvc::Policy.new(max_consoles: 1, max_type: 4)
      policy.name!("vm-1.a").should eq("vm-1.a")
      expect_raises(CApi::Refused) { policy.name!("a b") }
      expect_raises(CApi::Refused) { policy.name!("../x") }
      expect_raises(CApi::Refused) { policy.name!("") }
      policy.typed!("abcd")
      expect_raises(CApi::Refused) { policy.typed!("abcde") }
      expect_raises(ArgumentError) { CSvc::Policy.new(history: 0) }
    end
  end

  it_on_capsicum "captures output into history, log and events, and types input" do
    with_trap_capture do |_traps|
      client = console_client(CSvc::Policy.new(max_consoles: 4))
      events = Channel(String).new(16)
      client.on_output { |name, data| events.send("#{name}:#{String.new(data)}") }
      with_guest do |guest, device, log, path|
        client.attach("vm1", device, log)
        guest << "hello \e[1mworld\e[0m\r\n"
        guest.flush
        events.receive.should start_with("vm1:")
        eventually { String.new(client.history("vm1")).includes?("world") }
        client.text("vm1", 100).should eq("hello world")
        client.text("vm1", 3).should eq("rld")
        File.read(path).should contain("hello")

        client.type("vm1", "ls\r")
        buffer = Bytes.new(16)
        guest.read_timeout = 2.seconds
        String.new(buffer[0, guest.read(buffer)]).should eq("ls\r")
        expect_raises(CApi::Refused) { client.type("vm1", "x" * 1000) }
      end
    end
  end

  it_on_capsicum "reports closed for the current capture only, and keeps history after stop" do
    with_trap_capture do |_traps|
      client = console_client(CSvc::Policy.new(max_consoles: 4))
      closed = Channel(String).new(4)
      client.on_closed { |name| closed.send(name) }
      with_guest do |guest, device, log, _path|
        client.attach("vm1", device, log)
        guest << "bye\r\n"
        guest.flush
        eventually { String.new(client.history("vm1")).includes?("bye") }
        guest.close
        closed.receive.should eq("vm1")
        expect_raises(CApi::NotAttached) { client.type("vm1", "x") }
        String.new(client.history("vm1")).should contain("bye") # history stays
        client.forget("vm1")
        expect_raises(CApi::NotAttached) { client.history("vm1") }
        client.forget("vm1") # not an error
      end
      with_guest do |guest, device, log, _path|
        client.attach("vm2", device, log)
        client.stop("vm2")
        expect_raises(CApi::NotAttached) { client.type("vm2", "x") }
        guest.close
        sleep 50.milliseconds
        got = select
        when name = closed.receive then name
        else
          nil
        end
        got.should be_nil # stopped on purpose: no event
      end
    end
  end

  it_on_capsicum "stops at the console limit and lets an attach replace a capture of the same name" do
    with_trap_capture do |_traps|
      client = console_client(CSvc::Policy.new(max_consoles: 1))
      with_guest do |g1, d1, l1, _p1|
        with_guest do |g2, d2, l2, _p2|
          client.attach("a", d1, l1)
          expect_raises(CApi::Refused) { client.attach("b", d2, l2) }
          client.attach("a", d2, l2) # same name: replaced
          g1.close
          g2 << "second\r\n"
          g2.flush
          eventually { String.new(client.history("a")).includes?("second") }
        end
      end
    end
  end

  it_on_capsicum "logs in only at a login prompt, and says why when it cannot" do
    with_trap_capture do |_traps|
      client = console_client(CSvc::Policy.new(max_consoles: 4, login_timeout: 500.milliseconds))
      with_guest do |guest, device, log, _path|
        client.attach("vm1", device, log)
        guest.read_timeout = 3.seconds
        expect_raises(CApi::Refused) { client.login("vm1", "root", "pw") }.text.should contain("no login prompt")

        guest << "FreeBSD/amd64 (t1) (ttyu0)\r\n\r\nt1 login: "
        guest.flush
        eventually { String.new(client.history("vm1")).includes?("login: ") }
        done = Channel(Exception?).new(1)
        spawn do
          client.login("vm1", "root", "s3cret")
          done.send(nil)
        rescue ex
          done.send(ex)
        end
        buffer = Bytes.new(32)
        String.new(buffer[0, guest.read(buffer)]).should eq("root\r")
        guest << "root\r\nPassword:"
        guest.flush
        String.new(buffer[0, guest.read(buffer)]).should eq("s3cret\r")
        done.receive.should be_nil
      end

      with_guest do |guest, device, log, _path|
        client.attach("vm2", device, log)
        guest << "login: "
        guest.flush
        eventually { String.new(client.history("vm2")).includes?("login: ") }
        expect_raises(CApi::Refused) { client.login("vm2", "root", "pw") }.text.should eq("no password prompt after 0s")
      end
    end
  end

  it_on_capsicum "stops every capture when its client goes away" do
    with_trap_capture do |_traps|
      a, b = seqpacket_pair
      limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
      server = CSvc::Server.new(CSvc::Policy.new(max_consoles: 4))
      FreeBSD::Privsep::Edge.new(b, peer: "main", local: "console", limits: limits, dispatcher: server).start
      edge = FreeBSD::Privsep::Edge.new(a, peer: "console", local: "main", limits: limits).start
      client = CApi::Client.new(edge)
      with_guest do |guest, device, log, _path|
        client.attach("vm1", device, log)
        device.close # only the service holds this end now
        edge.close
        sleep 100.milliseconds
        guest.read_timeout = 1.second
        guest.read(Bytes.new(1)).should eq(0) # the service dropped its end: the guest sees EOF
      end
    end
  end
end
