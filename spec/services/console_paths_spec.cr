require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/console"

private alias PCSvc = FreeBSD::Services::Console
private alias PCApi = FreeBSD::Services::Console::Api

private def pc_client(policy : PCSvc::Policy) : PCApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "console", limits: limits, dispatcher: PCSvc::Server.new(policy)).start
  PCApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "console", local: "main", limits: limits).start)
end

private def pc_guest(log_readonly : Bool = false, &)
  guest, device = UNIXSocket.pair
  log = File.tempfile("console_paths_log")
  device_fd = IO::FileDescriptor.new(FreeBSD::Privsep.dup_fd(device.fd), blocking: true)
  log_fd = if log_readonly
             IO::FileDescriptor.new(LibC.open(log.path, LibC::O_RDONLY), blocking: true)
           else
             IO::FileDescriptor.new(FreeBSD::Privsep.dup_fd(log.fd), blocking: true)
           end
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

private def pc_eventually(timeout : Time::Span = 2.seconds, &)
  deadline = Time.instant + timeout
  until yield
    raise "condition not met within #{timeout}" if Time.instant >= deadline
    sleep 10.milliseconds
  end
end

describe "FreeBSD::Services::Console paths" do
  describe PCSvc::Policy do
    it "refuses every bad setting and name" do
      expect_raises(ArgumentError, /history/) { PCSvc::Policy.new(history: 0) }
      expect_raises(ArgumentError, /history/) { PCSvc::Policy.new(history: 64 * 1024 * 1024 + 1) }
      PCSvc::Policy.new(history: 64 * 1024 * 1024)
      expect_raises(ArgumentError, /max_consoles/) { PCSvc::Policy.new(max_consoles: -1) }
      PCSvc::Policy.new(max_consoles: 0)
      expect_raises(ArgumentError, /max_type/) { PCSvc::Policy.new(max_type: 0) }
      expect_raises(ArgumentError, /max_type/) { PCSvc::Policy.new(max_type: 65537) }
      PCSvc::Policy.new(max_type: 65536)
      policy = PCSvc::Policy.new
      ["a" * 64, "0", "a.b_c-d"].each { |name| policy.name!(name).should eq(name) }
      ["a" * 65, " a", "a ", "a\n", "\na", "-a", ".a", "a/b", "a\0b", "é", "a\nb", ""].each do |name|
        expect_raises(PCApi::Refused) { policy.name!(name) }.text.should match(/invalid console name/)
      end
      policy.typed!("x" * 256)
      expect_raises(PCApi::Refused) { policy.typed!("x" * 257) }
      expect_raises(PCApi::Refused) { policy.typed!("é" * 129) } # 258 bytes
    end
  end

  describe PCSvc::Ring do
    it "reports its size and tail" do
      ring = PCSvc::Ring.new(8)
      ring.size.should eq(0)
      ring.write("abc".to_slice)
      ring.size.should eq(3)
      String.new(ring.tail(100)).should eq("abc")
      String.new(ring.tail(0)).should eq("")
      String.new(ring.tail(2)).should eq("bc")
      ring.write("0123456789".to_slice)
      ring.size.should eq(8)
      String.new(ring.since(-5)).should eq("23456789")
      PCSvc::Stripper.strip("a\x7fb\x01c\x08d".to_slice).should eq("abcd") # DEL and other controls are dropped
    end
  end

  describe PCSvc::Server::Capture do
    it "refuses its device once stopped, and keeps going with a broken log" do
      guest, device = UNIXSocket.pair
      device_fd = IO::FileDescriptor.new(FreeBSD::Privsep.dup_fd(device.fd), blocking: true)
      device.close
      log = File.open("/dev/null", "r") # writing fails
      capture = PCSvc::Server::Capture.new("x", device_fd, log, 16)
      capture.device.should be(device_fd)
      capture.log("data".to_slice)
      capture.log("more".to_slice)
      capture.stop
      expect_raises(PCApi::NotAttached) { capture.device }
      capture.stop
      capture.stopped?.should be_true
      guest.close
    end
  end

  it_on_capsicum "names the reason for every refused call" do
    with_trap_capture do |_traps|
      client = pc_client(PCSvc::Policy.new(max_consoles: 4, max_type: 8))
      expect_raises(PCApi::NotAttached) { client.history("nope") }
      expect_raises(PCApi::NotAttached) { client.text("nope", 10) }
      expect_raises(PCApi::NotAttached) { client.type("nope", "x") }
      expect_raises(PCApi::NotAttached) { client.login("nope", "u", "p") }
      expect_raises(PCApi::NotAttached) { client.stop("nope") }
      expect_raises(PCApi::Refused) { client.forget("../x") }
      expect_raises(PCApi::Refused) { client.history("a b") }
      expect_raises(PCApi::Refused) { client.type("a b", "x") }
      pc_guest do |guest, device, log, _path|
        expect_raises(PCApi::Refused) { client.attach("bad name", device, log) }
        client.attach("vm1", device, log)
        expect_raises(PCApi::Refused) { client.text("vm1", 0) }.text.should match(/max_chars/)
        expect_raises(PCApi::Refused) { client.text("vm1", -3) }.text.should match(/max_chars/)
        expect_raises(PCApi::Refused) { client.type("vm1", "123456789") }.text.should match(/longer than 8/)
        client.type("vm1", "12345678")
        expect_raises(PCApi::Refused) { client.login("vm1", "", "pw") }.text.should match(/user must not be empty/)
        expect_raises(PCApi::Refused) { client.login("vm1", "u" * 9, "pw") }.text.should match(/longer than 8/)
        expect_raises(PCApi::Refused) { client.login("vm1", "u", "p" * 9) }.text.should match(/longer than 8/)
        client.text("vm1", 5).should eq("")
        guest << "x"
      end
    end
  end

  it_on_capsicum "keeps capturing when the log cannot be written, and tells when typing cannot reach the guest" do
    with_trap_capture do |_traps|
      client = pc_client(PCSvc::Policy.new(max_consoles: 4))
      pc_guest(log_readonly: true) do |guest, device, log, _path|
        client.attach("vm1", device, log)
        guest << "still captured\r\n"
        guest.flush
        pc_eventually { String.new(client.history("vm1")).includes?("still captured") }
        guest << "again\r\n"
        guest.flush
        pc_eventually { String.new(client.history("vm1")).includes?("again") }
        guest.close_read # the guest no longer reads: typing fails, capturing goes on
        expect_raises(PCApi::NotAttached) { client.type("vm1", "x") }.text.should match(/closed/)
      end
    end
  end

  it_on_capsicum "gives up a login when the console closes while waiting for the password prompt" do
    with_trap_capture do |_traps|
      client = pc_client(PCSvc::Policy.new(max_consoles: 4, login_timeout: 3.seconds))
      pc_guest do |guest, device, log, _path|
        client.attach("vm1", device, log)
        guest << "host login: "
        guest.flush
        pc_eventually { String.new(client.history("vm1")).includes?("login: ") }
        done = Channel(Exception?).new(1)
        spawn do
          client.login("vm1", "root", "pw")
          done.send(nil)
        rescue ex
          done.send(ex)
        end
        buffer = Bytes.new(16)
        guest.read_timeout = 2.seconds
        String.new(buffer[0, guest.read(buffer)]).should eq("root\r")
        guest.close
        ex = done.receive
        ex.should be_a(PCApi::Refused)
        ex.as(PCApi::Refused).text.should eq("the console closed")
      end
    end
  end

  it_on_capsicum "does not take a password prompt from before the user name was sent" do
    with_trap_capture do |_traps|
      client = pc_client(PCSvc::Policy.new(max_consoles: 4, login_timeout: 300.milliseconds))
      pc_guest do |guest, device, log, _path|
        client.attach("vm1", device, log)
        guest << "Password: \r\nhost login: "
        guest.flush
        pc_eventually { String.new(client.history("vm1")).includes?("login: ") }
        expect_raises(PCApi::Refused) { client.login("vm1", "root", "pw") }.text.should match(/no password prompt/)
        # the password was not typed
        buffer = Bytes.new(32)
        guest.read_timeout = 1.second
        String.new(buffer[0, guest.read(buffer)]).should eq("root\r")
        guest.read_timeout = 200.milliseconds
        expect_raises(IO::TimeoutError) { guest.read(buffer) }
      end
    end
  end
end
