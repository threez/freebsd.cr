require "./spec_helper"
require "file_utils"

FreeBSD::Privsep.service DaemonSvc do
  rpc upcase(s : String), returns: String
  rpc ping
  event hello_all(who : String)
end

class DaemonSvcHandler < DaemonSvc::Handler
  def upcase(s : String) : String
    s.upcase
  end

  def ping : Nil
  end
end

private def daemon_dir(mode : Int32 = 0o700) : String
  dir = File.join(Dir.tempdir, "privsep-daemon-#{Random::Secure.hex(6)}")
  Dir.mkdir(dir, mode)
  File.chmod(dir, mode) # umask must not matter
  dir
end

private def with_daemon_dir(mode : Int32 = 0o700, &)
  dir = daemon_dir(mode)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

private def start_daemon(path : String, uids = [LibC.getuid.to_i], log = IO::Memory.new, mode : Int32 = 0o600,
                         max_clients : Int32 = 32, limits = FreeBSD::Privsep::Limits.new) : FreeBSD::Privsep::Daemon
  FreeBSD::Privsep::Daemon.new(DaemonSvc, -> { DaemonSvcHandler.new }, socket: path, mode: mode,
    allow_uids: uids, log: log, max_clients: max_clients, limits: limits).start
end

describe FreeBSD::Privsep::Daemon do
  it_on_capsicum "serves clients on a socket with the requested mode, and removes it on stop" do
    with_daemon_dir do |dir|
      path = File.join(dir, "d.sock")
      daemon = start_daemon(path, mode: 0o600)
      begin
        stat = File.info(path)
        stat.type.socket?.should be_true
        (stat.permissions.value & 0o777).should eq(0o600)
        client = DaemonSvc::Client.connect(path, server_uid: LibC.getuid)
        client.upcase("abc").should eq("ABC")
        client.ping.should be_nil
        daemon.clients.should eq(1)
        client.close
      ensure
        daemon.stop
      end
      File.exists?(path).should be_false
      daemon.stopped?.should be_true
    end
  end

  it_on_capsicum "keeps a client alive when its daemon goes away (the connection is its own, not a graph edge)" do
    with_trap_capture do |traps|
      with_daemon_dir do |dir|
        path = File.join(dir, "d.sock")
        daemon = start_daemon(path)
        client = DaemonSvc::Client.connect(path)
        closed = Channel(Nil).new(1)
        client.edge.on_close { closed.send(nil) }
        client.ping.should be_nil
        daemon.stop
        closed.receive
        expect_raises(FreeBSD::Privsep::PeerGoneError) { client.ping }
        traps.none?.should be_true
      end
    end
  end

  it_on_capsicum "refuses a client whose uid is not allowed, before any handshake" do
    with_daemon_dir do |dir|
      path = File.join(dir, "d.sock")
      log = IO::Memory.new
      daemon = start_daemon(path, uids: [LibC.getuid.to_i + 1], log: log)
      begin
        client = DaemonSvc::Client.connect(path)
        expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { client.upcase("x") }
        daemon.refused.should eq(1)
        daemon.clients.should eq(0)
        log.to_s.should contain("refused uid=#{LibC.getuid}")
      ensure
        daemon.stop
      end
    end
  end

  it_on_capsicum "allows a client by group" do
    with_daemon_dir do |dir|
      path = File.join(dir, "d.sock")
      me = FreeBSD::Privsep::Daemon.peer_credentials(UNIXSocket.pair(Socket::Type::SEQPACKET)[0])
      daemon = FreeBSD::Privsep::Daemon.new(DaemonSvc, -> { DaemonSvcHandler.new }, socket: path,
        allow_gids: [me.gids.first.to_i], log: nil).start
      begin
        DaemonSvc::Client.connect(path).upcase("g").should eq("G")
      ensure
        daemon.stop
      end
    end
  end

  it_on_capsicum "reads the peer's credentials from the kernel" do
    a, _b = UNIXSocket.pair(Socket::Type::SEQPACKET)
    peer = FreeBSD::Privsep::Daemon.peer_credentials(a)
    peer.uid.should eq(LibC.getuid)
    peer.pid.should eq(Process.pid)
  end

  it_on_capsicum "refuses a daemon whose uid is not the expected one" do
    with_daemon_dir do |dir|
      path = File.join(dir, "d.sock")
      daemon = start_daemon(path)
      begin
        expect_raises(FreeBSD::Privsep::Error, /runs as uid/) do
          DaemonSvc::Client.connect(path, server_uid: LibC.getuid + 1)
        end
      ensure
        daemon.stop
      end
    end
  end

  it_on_capsicum "needs an allow-list" do
    expect_raises(ArgumentError, /allow_uids/) do
      FreeBSD::Privsep::Daemon.new(DaemonSvc, -> { DaemonSvcHandler.new }, socket: "/tmp/x.sock")
    end
    expect_raises(ArgumentError, /allow_uids/) do
      FreeBSD::Privsep::Daemon.new(DaemonSvc, -> { DaemonSvcHandler.new }, socket: "/tmp/x.sock", allow_uids: [] of Int32)
    end
  end

  it_on_capsicum "refuses a directory that others can write to, or that is not ours" do
    with_daemon_dir(0o770) do |dir|
      expect_raises(FreeBSD::Privsep::Daemon::InsecureDirectoryError, /writable by group or others/) do
        start_daemon(File.join(dir, "d.sock"))
      end
    end
    expect_raises(FreeBSD::Privsep::Daemon::InsecureDirectoryError, /writable by group or others/) do
      start_daemon(File.join(Dir.tempdir, "privsep-in-tmp.sock")) # the sticky, world-writable /tmp
    end
  end

  it_on_capsicum "does not follow a symlink as the directory" do
    with_daemon_dir do |dir|
      real = File.join(dir, "real")
      Dir.mkdir(real, 0o700)
      link = File.join(dir, "link")
      File.symlink(real, link)
      expect_raises(FreeBSD::SafeFS::Error) { start_daemon(File.join(link, "d.sock")) }
    end
  end

  it_on_capsicum "replaces a stale socket, but not a live one, a symlink or a file" do
    with_daemon_dir do |dir|
      path = File.join(dir, "d.sock")
      daemon = start_daemon(path)
      begin
        expect_raises(FreeBSD::Privsep::Daemon::AlreadyRunningError) { start_daemon(path) }
      ensure
        daemon.stop
      end
      # a dead socket left behind by a crash: the listener is gone, the file is not
      crashed = start_daemon(path)
      crashed.@server.not_nil!.close
      # a crashed process takes its descriptors with it; an open directory
      # descriptor in the runner would make every later jail_attach fail
      LibC.close(crashed.@dirfd)
      File.exists?(path).should be_true
      again = start_daemon(path)
      DaemonSvc::Client.connect(path).ping.should be_nil
      again.stop
      File.write(path, "not a socket")
      expect_raises(FreeBSD::Privsep::Daemon::InsecureDirectoryError, /not a socket/) { start_daemon(path) }
      File.delete(path)
      File.symlink("/etc/passwd", path)
      expect_raises(FreeBSD::Privsep::Daemon::InsecureDirectoryError, /not a socket/) { start_daemon(path) }
      File.exists?("/etc/passwd").should be_true
    end
  end

  it_on_capsicum "does not remove a socket that is not its own on stop" do
    with_daemon_dir do |dir|
      path = File.join(dir, "d.sock")
      daemon = start_daemon(path)
      File.delete(path)
      File.write(path, "someone else's file")
      daemon.stop
      File.read(path).should eq("someone else's file")
    end
  end

  it_on_capsicum "caps concurrent clients" do
    with_daemon_dir do |dir|
      path = File.join(dir, "d.sock")
      daemon = start_daemon(path, max_clients: 2)
      begin
        a = DaemonSvc::Client.connect(path)
        b = DaemonSvc::Client.connect(path)
        a.ping
        b.ping
        c = DaemonSvc::Client.connect(path)
        expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { c.ping }
        daemon.refused.should eq(1)
        a.upcase("still").should eq("STILL")
        a.close
        sleep 50.milliseconds
        DaemonSvc::Client.connect(path).ping.should be_nil # a slot is free again
      ensure
        daemon.stop
      end
    end
  end

  it_on_capsicum "traps one misbehaving client without taking the daemon or the others down" do
    with_daemon_dir do |dir|
      path = File.join(dir, "d.sock")
      log = IO::Memory.new
      daemon = start_daemon(path, log: log)
      begin
        good = DaemonSvc::Client.connect(path)
        good.ping
        evil = UNIXSocket.new(path, Socket::Type::SEQPACKET)
        send_raw_record(evil, raw_hello("evil"))
        send_raw_record(evil, raw_message("call", id: 1_u64, op: "no_such_rpc"))
        sleep 200.milliseconds
        log.to_s.should contain("trapped uid=#{LibC.getuid}")
        log.to_s.should contain("unknown op")
        daemon.clients.should eq(1)
        good.upcase("alive").should eq("ALIVE")
        # garbage is a trap too
        garbage = UNIXSocket.new(path, Socket::Type::SEQPACKET)
        send_raw_record(garbage, Bytes.new(40, 7_u8))
        sleep 100.milliseconds
        log.to_s.should contain("magic")
        good.ping.should be_nil
      ensure
        daemon.stop
      end
    end
  end

  it_on_capsicum "gives every client its own limits" do
    with_daemon_dir do |dir|
      path = File.join(dir, "d.sock")
      log = IO::Memory.new
      limits = FreeBSD::Privsep::Limits.new(rate: 5, burst: 1)
      daemon = start_daemon(path, log: log, limits: limits)
      begin
        # a client that ignores the rate limit is trapped...
        raw = UNIXSocket.new(path, Socket::Type::SEQPACKET)
        send_raw_record(raw, raw_hello("greedy"))
        8.times { |i| send_raw_record(raw, raw_message("call", id: (i + 1).to_u64, op: "ping")) }
        sleep 300.milliseconds
        log.to_s.should contain("rate limit")
        # ...an honest one is not.
        honest = DaemonSvc::Client.connect(path, limits: limits)
        3.times { honest.ping }
      ensure
        daemon.stop
      end
    end
  end

  it_on_capsicum "delivers events from a shared handler to every client" do
    with_daemon_dir do |dir|
      path = File.join(dir, "d.sock")
      shared = DaemonSvcHandler.new
      daemon = FreeBSD::Privsep::Daemon.new(DaemonSvc, -> { shared }, socket: path,
        allow_uids: [LibC.getuid.to_i], log: nil).start
      begin
        got = Channel(String).new(2)
        clients = Array.new(2) do
          c = DaemonSvc::Client.connect(path)
          c.on_hello_all { |who| got.send(who) }
          c.ping
          c
        end
        shared.emit_hello_all("everyone")
        [got.receive, got.receive].should eq(["everyone", "everyone"])
        clients.each(&.close)
      ensure
        daemon.stop
      end
    end
  end
end
