require "./spec_helper"
require "file_utils"

# Adversarial and edge paths of `Privsep::Daemon`: a root daemon's socket is
# an attack surface, so every refusal and failure branch is exercised.

FreeBSD::Privsep.service PathSvc do
  rpc upcase(s : String), returns: String
  rpc ping
  rpc whoami, returns: UInt32
end

class PathSvcHandler < PathSvc::Handler
  def initialize(@edge : FreeBSD::Privsep::Edge? = nil)
  end

  def upcase(s : String) : String
    s.upcase
  end

  def ping : Nil
  end

  def whoami : UInt32
    @edge.try(&.credentials.try(&.uid)) || 0xffff_u32
  end
end

# Another API: its handler must never be served by a `PathSvc` daemon.
FreeBSD::Privsep.service ForeignSvc do
  rpc ping
end

class ForeignSvcHandler < ForeignSvc::Handler
  def ping : Nil
  end
end

private def path_dir(mode : Int32 = 0o700) : String
  dir = File.join(Dir.tempdir, "privsep-dpaths-#{Random::Secure.hex(6)}")
  Dir.mkdir(dir, mode)
  File.chmod(dir, mode)
  dir
end

private def in_path_dir(mode : Int32 = 0o700, &)
  dir = path_dir(mode)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

private def path_daemon(path : String, log : IO? = IO::Memory.new, uids : Array(Int32)? = [LibC.getuid.to_i],
                        gids : Array(Int32)? = nil, max_clients : Int32 = 32, mode : Int32 = 0o600,
                        limits = FreeBSD::Privsep::Limits.new) : FreeBSD::Privsep::Daemon
  FreeBSD::Privsep::Daemon.new(PathSvc, -> { PathSvcHandler.new }, socket: path, mode: mode,
    allow_uids: uids, allow_gids: gids, max_clients: max_clients, log: log, limits: limits).start
end

# Wait (briefly) for a condition that another fiber establishes.
private def eventually(within : Time::Span = 2.seconds, &) : Bool
  deadline = Time.instant + within
  until yield
    return false if Time.instant > deadline
    sleep 10.milliseconds
  end
  true
end

describe FreeBSD::Privsep::Daemon do
  describe "arguments" do
    it_on_capsicum "refuses an allow-list that names nobody, a bad mode, no clients and unusable socket names" do
      factory = -> { PathSvcHandler.new }
      make = ->(socket : String, mode : Int32, max : Int32) do
        FreeBSD::Privsep::Daemon.new(PathSvc, factory, socket: socket, mode: mode, allow_uids: [0], max_clients: max, log: nil)
      end
      expect_raises(ArgumentError, /not a file mode/) { make.call("/x/d.sock", 0o700, 1) }  # execute bits
      expect_raises(ArgumentError, /not a file mode/) { make.call("/x/d.sock", 0o4600, 1) } # setuid
      expect_raises(ArgumentError, /not a file mode/) { make.call("/x/d.sock", 0, 1) }      # nobody may connect
      expect_raises(ArgumentError, /max_clients/) { make.call("/x/d.sock", 0o600, 0) }
      expect_raises(ArgumentError, /max_clients/) { make.call("/x/d.sock", 0o600, -3) }
      expect_raises(ArgumentError, /path is empty/) { make.call("", 0o600, 1) }
      expect_raises(ArgumentError, /no usable file name/) { make.call("/x/..", 0o600, 1) }
      expect_raises(ArgumentError, /no usable file name/) { make.call("/x/.", 0o600, 1) }
      expect_raises(ArgumentError, /no usable file name/) { make.call("/", 0o600, 1) }
      expect_raises(ArgumentError, /no usable file name/) { make.call("/x/#{"n" * 104}", 0o600, 1) } # sun_path is 104 bytes
      expect_raises(ArgumentError, /null byte/) { make.call("/x/a\0b", 0o600, 1) }
      make.call("/x/#{"n" * 103}", 0o600, 1).path.should end_with("n" * 103)
    end

    it_on_capsicum "only needs gids, and an empty uid list with gids still refuses the wrong group" do
      with_trap_capture do
        in_path_dir do |dir|
          path = File.join(dir, "g.sock")
          me = FreeBSD::Privsep::Daemon.peer_credentials(UNIXSocket.pair(Socket::Type::SEQPACKET)[0])
          other_gid = me.gids.max.to_i + 1000
          daemon = path_daemon(path, uids: nil, gids: [other_gid])
          begin
            client = PathSvc::Client.connect(path)
            expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { client.ping }
            daemon.refused.should eq(1)
          ensure
            daemon.stop
          end
        end
      end
    end

    it_on_capsicum "decides on uid or group, never on both being listed wrongly" do
      in_path_dir do |dir|
        me = FreeBSD::Privsep::Daemon.peer_credentials(UNIXSocket.pair(Socket::Type::SEQPACKET)[0])
        daemon = path_daemon(File.join(dir, "a.sock"), uids: [me.uid.to_i + 1], gids: [me.gids.first.to_i + 100_000])
        daemon.allowed?(me).should be_false
        daemon.allowed?(FreeBSD::Privsep::PeerCredentials.new(uid: me.uid + 1, gids: [] of UInt32, pid: 1)).should be_true
        daemon.allowed?(FreeBSD::Privsep::PeerCredentials.new(uid: 99_999, gids: [me.gids.first.to_u32 + 100_000], pid: 1)).should be_true
        daemon.allowed?(FreeBSD::Privsep::PeerCredentials.new(uid: 99_999, gids: [] of UInt32, pid: 1)).should be_false
        daemon.stop # never started: nothing to close, nothing to remove
        daemon.stopped?.should be_true
      end
    end
  end

  describe "factories" do
    it_on_capsicum "builds a handler per client from its edge (Proc and block forms)" do
      in_path_dir do |dir|
        per_edge = ->(edge : FreeBSD::Privsep::Edge) { PathSvcHandler.new(edge) }
        a = FreeBSD::Privsep::Daemon.new(PathSvc, per_edge, socket: File.join(dir, "a.sock"),
          allow_uids: [LibC.getuid.to_i], log: nil).start
        b = FreeBSD::Privsep::Daemon.new(PathSvc, socket: File.join(dir, "b.sock"),
          allow_uids: [LibC.getuid.to_i], log: nil) { |edge| PathSvcHandler.new(edge) }.start
        begin
          PathSvc::Client.connect(File.join(dir, "a.sock")).whoami.should eq(LibC.getuid)
          PathSvc::Client.connect(File.join(dir, "b.sock")).whoami.should eq(LibC.getuid)
        ensure
          a.stop
          b.stop
        end
      end
    end

    it_on_capsicum "drops a client whose handler serves another API, and keeps serving" do
      in_path_dir do |dir|
        log = IO::Memory.new
        path = File.join(dir, "d.sock")
        daemon = FreeBSD::Privsep::Daemon.new(PathSvc, -> { ForeignSvcHandler.new }, socket: path,
          allow_uids: [LibC.getuid.to_i], log: log).start
        begin
          client = PathSvc::Client.connect(path)
          expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { client.ping }
          eventually { log.to_s.includes?("dropping client") }.should be_true
          log.to_s.should contain("handler serves API")
          daemon.clients.should eq(0)
        ensure
          daemon.stop
        end
      end
    end

    it_on_capsicum "drops a client whose factory raises, and serves the next one" do
      in_path_dir do |dir|
        log = IO::Memory.new
        path = File.join(dir, "d.sock")
        calls = 0
        factory = -> do
          calls += 1
          raise "no session for you" if calls == 1
          PathSvcHandler.new
        end
        daemon = FreeBSD::Privsep::Daemon.new(PathSvc, factory, socket: path, allow_uids: [LibC.getuid.to_i], log: log).start
        begin
          first = PathSvc::Client.connect(path)
          expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { first.ping }
          log.to_s.should contain("dropping a client: Exception")
          daemon.clients.should eq(0)
          PathSvc::Client.connect(path).upcase("next").should eq("NEXT")
        ensure
          daemon.stop
        end
      end
    end
  end

  describe "run" do
    it_on_capsicum "blocks until SIGTERM when trapping signals, then restores the default handler" do
      in_path_dir do |dir|
        path = File.join(dir, "d.sock")
        done = Channel(Nil).new
        spawn(name: "daemon run") do
          FreeBSD::Privsep::Daemon.run(PathSvc, -> { PathSvcHandler.new }, socket: path,
            allow_uids: [LibC.getuid.to_i], log: nil)
          done.send(nil)
        end
        eventually { File.exists?(path) }.should be_true
        PathSvc::Client.connect(path).ping.should be_nil
        Process.signal(Signal::TERM, Process.pid)
        select
        when done.receive
        when timeout(3.seconds)
          raise "daemon did not stop on SIGTERM"
        end
        File.exists?(path).should be_false
      end
    end

    it_on_capsicum "runs with a block factory and stops on SIGINT" do
      in_path_dir do |dir|
        path = File.join(dir, "d.sock")
        done = Channel(Nil).new
        spawn(name: "daemon run block") do
          FreeBSD::Privsep::Daemon.run(PathSvc, socket: path, allow_uids: [LibC.getuid.to_i], log: nil) do |edge|
            PathSvcHandler.new(edge)
          end
          done.send(nil)
        end
        eventually { File.exists?(path) }.should be_true
        PathSvc::Client.connect(path).whoami.should eq(LibC.getuid)
        Process.signal(Signal::INT, Process.pid)
        select
        when done.receive
        when timeout(3.seconds)
          raise "daemon did not stop on SIGINT"
        end
      end
    end

    it_on_capsicum "returns from run(false) on stop() without touching signal handlers, and stop twice is harmless" do
      in_path_dir do |dir|
        path = File.join(dir, "d.sock")
        daemon = path_daemon(path)
        done = Channel(Nil).new
        spawn(name: "daemon run plain") do
          daemon.run(false)
          done.send(nil)
        end
        Fiber.yield
        daemon.stop
        daemon.stop
        select
        when done.receive
        when timeout(2.seconds)
          raise "run(false) did not return"
        end
        daemon.stopped?.should be_true
        File.exists?(path).should be_false
      end
    end

    it_on_capsicum "refuses to start twice" do
      in_path_dir do |dir|
        daemon = path_daemon(File.join(dir, "d.sock"))
        begin
          expect_raises(FreeBSD::Privsep::Error, /already started/) { daemon.start }
        ensure
          daemon.stop
        end
      end
    end
  end

  describe "hostile clients" do
    it_on_capsicum "lets a client that connects and says nothing hold a slot, until it goes away (SVC-6)" do
      in_path_dir do |dir|
        path = File.join(dir, "d.sock")
        daemon = path_daemon(path, max_clients: 1)
        begin
          silent = UNIXSocket.new(path, Socket::Type::SEQPACKET)
          eventually { daemon.clients == 1 }.should be_true
          other = PathSvc::Client.connect(path)
          expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { other.ping }
          daemon.refused.should eq(1)
          silent.close
          eventually { daemon.clients == 0 }.should be_true
          PathSvc::Client.connect(path).ping.should be_nil
        ensure
          daemon.stop
        end
      end
    end

    it_on_capsicum "closes silent clients when it stops" do
      in_path_dir do |dir|
        path = File.join(dir, "d.sock")
        daemon = path_daemon(path)
        silent = Array.new(3) { UNIXSocket.new(path, Socket::Type::SEQPACKET) }
        eventually { daemon.clients == 3 }.should be_true
        daemon.stop
        silent.each do |socket|
          socket.read_timeout = 1.second
          buffer = Bytes.new(4096)
          socket.read(buffer)              # the daemon's hello
          socket.read(buffer).should eq(0) # then EOF
        end
      end
    end

    it_on_capsicum "survives a flood of connections beyond the limit and serves afterwards" do
      in_path_dir do |dir|
        path = File.join(dir, "d.sock")
        daemon = path_daemon(path, max_clients: 4)
        begin
          held = Array.new(4) { UNIXSocket.new(path, Socket::Type::SEQPACKET) }
          eventually { daemon.clients == 4 }.should be_true
          flood = Array.new(60) { UNIXSocket.new(path, Socket::Type::SEQPACKET) }
          eventually { daemon.refused >= 60 }.should be_true
          daemon.clients.should eq(4)
          flood.each(&.close)
          held.each(&.close)
          eventually { daemon.clients == 0 }.should be_true
          PathSvc::Client.connect(path).upcase("up").should eq("UP")
        ensure
          daemon.stop
        end
      end
    end

    it_on_capsicum "forgets a client that disconnects in the middle of its hello, or right after connecting" do
      in_path_dir do |dir|
        path = File.join(dir, "d.sock")
        log = IO::Memory.new
        daemon = path_daemon(path, log: log)
        begin
          hello = raw_hello("half")
          cut = UNIXSocket.new(path, Socket::Type::SEQPACKET)
          send_raw_record(cut, hello[0, hello.size // 2]) # a truncated hello: a protocol violation
          eventually { log.to_s.includes?("trapped uid=") }.should be_true
          UNIXSocket.new(path, Socket::Type::SEQPACKET).close # gone before the daemon looked at it
          full = UNIXSocket.new(path, Socket::Type::SEQPACKET)
          send_raw_record(full, hello)
          full.close # hello sent, nothing more
          eventually { daemon.clients == 0 }.should be_true
          PathSvc::Client.connect(path).ping.should be_nil
        ensure
          daemon.stop
        end
      end
    end

    it_on_capsicum "traps a client that sends calls before its hello" do
      in_path_dir do |dir|
        path = File.join(dir, "d.sock")
        log = IO::Memory.new
        daemon = path_daemon(path, log: log)
        begin
          rude = UNIXSocket.new(path, Socket::Type::SEQPACKET)
          send_raw_record(rude, raw_message("call", id: 1_u64, op: "ping"))
          eventually { log.to_s.includes?("expected HELLO") }.should be_true
          daemon.clients.should eq(0)
        ensure
          daemon.stop
        end
      end
    end
  end

  describe "the socket path" do
    it_on_capsicum "refuses a symlink in the socket's place, also one to a live socket" do
      in_path_dir do |dir|
        live = path_daemon(File.join(dir, "live.sock"))
        begin
          link = File.join(dir, "link.sock")
          File.symlink(File.join(dir, "live.sock"), link)
          expect_raises(FreeBSD::Privsep::Daemon::InsecureDirectoryError, /not a socket/) { path_daemon(link) }
          File.symlink?(link).should be_true # left alone
          PathSvc::Client.connect(File.join(dir, "live.sock")).ping.should be_nil
        ensure
          live.stop
        end
      end
    end

    it_on_capsicum "refuses a directory in the socket's place and a missing or non-directory parent" do
      in_path_dir do |dir|
        Dir.mkdir(File.join(dir, "d.sock"), 0o700)
        expect_raises(FreeBSD::Privsep::Daemon::InsecureDirectoryError, /not a socket/) { path_daemon(File.join(dir, "d.sock")) }
        File.exists?(File.join(dir, "d.sock")).should be_true
        expect_raises(FreeBSD::SafeFS::Error) { path_daemon(File.join(dir, "missing", "d.sock")) }
        File.write(File.join(dir, "file"), "x")
        expect_raises(FreeBSD::SafeFS::Error) { path_daemon(File.join(dir, "file", "d.sock")) }
      end
    end

    it_on_capsicum "does not leave the directory open after a refused start" do
      in_path_dir(0o777) do |dir|
        before = FreeBSD::Capsicum.open_descriptors.size
        5.times do
          expect_raises(FreeBSD::Privsep::Daemon::InsecureDirectoryError) { path_daemon(File.join(dir, "d.sock")) }
        end
        FreeBSD::Capsicum.open_descriptors.size.should eq(before)
      end
    end

    it_on_capsicum "refuses a directory that only the group can write to, and one only others can" do
      [0o720, 0o702, 0o722].each do |mode|
        in_path_dir(mode) do |dir|
          expect_raises(FreeBSD::Privsep::Daemon::InsecureDirectoryError, /writable by group or others/) do
            path_daemon(File.join(dir, "d.sock"))
          end
        end
      end
      in_path_dir(0o755) { |dir| path_daemon(File.join(dir, "d.sock")).stop } # readable is fine
    end

    it_on_capsicum "creates the socket with the requested mode whatever the umask is" do
      in_path_dir do |dir|
        old = LibC.umask(LibC::ModeT.new(0o777))
        begin
          daemon = path_daemon(File.join(dir, "d.sock"), mode: 0o660)
          begin
            (File.info(File.join(dir, "d.sock")).permissions.value & 0o777).should eq(0o660)
          ensure
            daemon.stop
          end
        ensure
          LibC.umask(old)
        end
      end
    end

    it_on_capsicum "does not replace a socket that someone else answers on, from a second daemon" do
      in_path_dir do |dir|
        path = File.join(dir, "d.sock")
        first = path_daemon(path)
        begin
          second = FreeBSD::Privsep::Daemon.new(PathSvc, -> { PathSvcHandler.new }, socket: path,
            allow_uids: [LibC.getuid.to_i], log: nil)
          expect_raises(FreeBSD::Privsep::Daemon::AlreadyRunningError) { second.start }
          second.stop
          File.exists?(path).should be_true # the second one's stop must not remove the first one's socket
          PathSvc::Client.connect(path).ping.should be_nil
        ensure
          first.stop
        end
      end
    end

    it_on_capsicum "refuses a directory or socket owned by another user (root only)" do
      pending!("requires root") unless LibC.getuid == 0
      in_path_dir do |dir|
        File.chown(dir, 65534, 0)
        expect_raises(FreeBSD::Privsep::Daemon::InsecureDirectoryError, /owned by uid 65534/) { path_daemon(File.join(dir, "d.sock")) }
        File.chown(dir, 0, 0)
        path = File.join(dir, "d.sock")
        stale = path_daemon(path)
        stale.@server.not_nil!.close
        LibC.close(stale.@dirfd)
        File.chown(path, 65534, 0)
        expect_raises(FreeBSD::Privsep::Daemon::InsecureDirectoryError, /socket of uid 65534/) { path_daemon(path) }
      end
    end
  end

  describe "client side" do
    it_on_capsicum "closes the edge when the daemon breaks the protocol, and the process goes on" do
      in_path_dir do |dir|
        path = File.join(dir, "fake.sock")
        server = UNIXServer.new(path, Socket::Type::SEQPACKET)
        begin
          spawn(name: "fake daemon") do
            if conn = server.accept?
              send_raw_record(conn, Bytes.new(40, 9_u8)) # garbage: no libnv magic
              sleep 1.second
              conn.close
            end
          end
          client = PathSvc::Client.connect(path)
          expect_raises(FreeBSD::Privsep::PeerGoneError | FreeBSD::Privsep::TimeoutError) { client.ping }
          client.edge.closed?.should be_true
        ensure
          server.close
        end
      end
    end
  end

  describe "accept failures" do
    it_on_capsicum "logs and retries when accept fails (no descriptors left), then serves" do
      in_path_dir do |dir|
        path = File.join(dir, "d.sock")
        log = IO::Memory.new
        daemon = path_daemon(path, log: log)
        limit = uninitialized LibC::Rlimit
        LibC.getrlimit(LibC::RLIMIT_NOFILE, pointerof(limit))
        saved = limit
        begin
          client = UNIXSocket.new(path, Socket::Type::SEQPACKET)
          # allow no new descriptor: the pending accept fails with EMFILE
          capped = LibC::Rlimit.new(rlim_cur: LibC::RlimT.new(0), rlim_max: saved.rlim_max)
          LibPrivsep.setrlimit(LibC::RLIMIT_NOFILE, pointerof(capped))
          eventually { log.to_s.includes?("accept failed") }.should be_true
          LibPrivsep.setrlimit(LibC::RLIMIT_NOFILE, pointerof(saved))
          eventually(3.seconds) { daemon.clients == 1 }.should be_true
          client.close
        ensure
          LibPrivsep.setrlimit(LibC::RLIMIT_NOFILE, pointerof(saved))
          daemon.stop
        end
      end
    end
  end
end
