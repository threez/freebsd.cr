require "./sqlite_support"

private alias LaunchSvc = FreeBSD::Services::Sqlite
private alias LaunchApi = FreeBSD::Services::Sqlite::Api

private LAUNCH_BIN = File.tempname("sqlite_graph", "")

private def launch_eventually(within : Time::Span = 3.seconds, &)
  deadline = Time.instant + within
  until yield
    raise "condition not reached within #{within}" if Time.instant > deadline
    sleep 5.milliseconds
  end
end

# The service started for real: by `Sandbox.define` (a pdfork'd, Capsicum'd
# process with the `sqlite` directive) and by `Privsep::Daemon`. Several
# clients, one session each.
describe "FreeBSD::Services::Sqlite launched" do
  it_on_capsicum "runs as a Sandbox.define process (sqlite directive) with one session per client edge" do
    unless File.exists?(LAUNCH_BIN)
      fixture = File.join(__DIR__, "fixtures", "sqlite_graph.cr")
      build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", LAUNCH_BIN] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      raise "fixture build failed" unless build.success?
    end
    tmp = File.tempname("sqlite_graph", "")
    Dir.mkdir(tmp)
    begin
      stdout = IO::Memory.new
      stderr = IO::Memory.new
      status = Process.run(LAUNCH_BIN, output: stdout, error: stderr, env: {"DB_DIR" => tmp})
      status.exit_code.should eq(0), "exit #{status.exit_code}\nstdout:\n#{stdout}\nstderr:\n#{stderr}"
      out = stdout.to_s
      out.should contain("main add: 1")
      out.should contain("other add: 2")
      out.should contain("main count: 2")
      out.should contain("other during main tx: 2")                         # main's uncommitted row is not visible
      out.should contain("other stray commit: bad_request: no transaction") # not main's transaction
      out.should contain("other after commit: 3")
      out.should contain("main final: 3") # the rolled-back row is gone
      # the WAL files were made beside the database through the directory descriptor
      Dir.children(tmp).sort!.should contain("app.db-wal")
    ensure
      FileUtils.rm_rf(tmp)
    end
  end

  it_on_capsicum "runs behind Privsep::Daemon: a session per client, rollback when a client disconnects" do
    SqliteSpecSupport.with_dir do |tmp, dir|
      sock_dir = File.join(Dir.tempdir, "sqlite-daemon-#{Random::Secure.hex(6)}")
      Dir.mkdir(sock_dir, 0o700)
      File.chmod(sock_dir, 0o700)
      path = File.join(sock_dir, "db.sock")
      service = LaunchSvc::Service.new(migrations: SqliteSpecSupport::MIGRATIONS) do
        config = SqliteSpecSupport.config_for(dir)
        config.busy_timeout = 5.milliseconds
        config
      end
      daemon = FreeBSD::Privsep::Daemon.new(LaunchApi, service.factory, socket: path,
        allow_uids: [LibC.getuid.to_i], max_clients: 3, log: IO::Memory.new).start
      begin
        a = LaunchSvc::Client.new(LaunchApi::Client.connect(path))
        b = LaunchSvc::Client.new(LaunchApi::Client.connect(path))

        # a's write transaction is its own: b cannot commit it, reads do not see it
        a.api.begin_tx("write")
        a.execute("add", {"body" => "pending", "author" => "a"})
        expect_raises(LaunchApi::BadRequest) { b.api.commit }
        b.scalar(Int64, "count").should eq(0)

        # b's write has to wait for a's lock and gets Busy: a benign error,
        # many of them do not trap the edge
        300.times do
          expect_raises(LaunchApi::Busy) { b.execute("add", {"body" => "x", "author" => "b"}) }
        end
        b.scalar(Int64, "count").should eq(0) # the edge is still fine

        # a disconnects without committing: the service rolls the transaction
        # back and releases the write lock
        a.close
        launch_eventually do
          b.execute("add", {"body" => "after", "author" => "b"})
          true
        rescue LaunchApi::Busy
          false
        end
        b.scalar(Int64, "count").should eq(1)
        b.rows("all").map(&.string("body")).should eq(["after"])

        # per-client state is released with the client
        launch_eventually { daemon.clients == 1 }
        b.close
      ensure
        daemon.stop
        service.close
        FileUtils.rm_rf(sock_dir)
      end
      File.exists?(File.join(tmp, "app.db")).should be_true
    end
  end

  it_on_capsicum "serves the Daemon from a Capsicum'd process (capability mode, WAL beside the database)" do
    SqliteSpecSupport.with_dir do |tmp, dir|
      sock_dir = File.join(Dir.tempdir, "sqlite-daemon-#{Random::Secure.hex(6)}")
      Dir.mkdir(sock_dir, 0o700)
      File.chmod(sock_dir, 0o700)
      path = File.join(sock_dir, "db.sock")
      ready = IO.pipe
      pd = FreeBSD::Capsicum.pdfork do
        ready[0].close
        service = LaunchSvc::Service.new(migrations: SqliteSpecSupport::MIGRATIONS) { SqliteSpecSupport.config_for(dir) }
        service.open
        daemon = FreeBSD::Privsep::Daemon.new(LaunchApi, service.factory, socket: path,
          allow_uids: [LibC.getuid.to_i], log: IO::Memory.new).start
        # accepting needs no path; the socket is bound already
        FreeBSD::Capsicum.sandbox!
        ready[1].puts "ok"
        ready[1].flush
        ready[1].gets # the parent closes its end when done
        daemon.stop rescue nil
        0
      end
      ready[1].close
      begin
        ready[0].gets.should eq("ok")
        db = LaunchSvc::Client.new(LaunchApi::Client.connect(path))
        db.execute("add", {"body" => "in capability mode", "author" => "x"}).changes.should eq(1)
        other = LaunchSvc::Client.new(LaunchApi::Client.connect(path))
        other.scalar(Int64, "count").should eq(1)
        db.close
        other.close
        Dir.children(tmp).sort!.should contain("app.db-wal")
      ensure
        ready[0].close # the child sees EOF and exits
      end
      status = pd.wait(10.seconds)
      unless status
        pd.kill(Signal::KILL)
        status = pd.wait
      end
      pd.close
      FileUtils.rm_rf(sock_dir)
      status.try(&.success?).should be_true
    end
  end
end

Spec.after_suite do
  File.delete(LAUNCH_BIN) if File.exists?(LAUNCH_BIN)
end
