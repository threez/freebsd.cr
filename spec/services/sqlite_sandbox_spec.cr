require "./sqlite_support"

private alias SqbSvc = FreeBSD::Services::Sqlite
private alias SqbApi = FreeBSD::Services::Sqlite::Api

# The service process after cap_enter: the database, its -wal and -shm files
# are reached only through the directory descriptor (the openat VFS).
describe "FreeBSD::Services::Sqlite in capability mode" do
  it_on_capsicum "serves named statements, transactions and cursors from a Capsicum'd process" do
    SqliteSpecSupport.with_dir do |tmp, dir|
      config = SqliteSpecSupport.config_for(dir)
      config.allow_checkpoint = true
      config.allow_integrity_check = true
      config.allow_user_version = true
      config.adhoc = SqbSvc::AdHoc.new(tables: ["notes"])
      status = SqliteSpecSupport.in_sandbox(config) do |db, _pd|
        db.execute("add", {"body" => "sandboxed", "author" => "ann"}).changes.should eq(1)
        db.rows("all").map(&.string("body")).should eq(["sandboxed"])
        db.transaction { |tx| tx.execute("add", {"body" => "two", "author" => "ann"}) }
        db.scalar(Int64, "count").should eq(2)
        seen = 0
        db.each("all", page: 1) { |_row| seen += 1 }
        seen.should eq(2)
        db.user_version.should eq(2)
        db.integrity_check.should be_true
        db.exec("SELECT count(*) FROM notes").rows.first.first.should eq(2)
        # a client cannot change the journal mode or reach other files
        expect_raises(SqbApi::Denied) { db.exec("PRAGMA journal_mode = DELETE") }
        expect_raises(SqbApi::Denied) { db.exec("ATTACH '/etc/passwd' AS p") }

        # the sidecars were created beside the database through the descriptor
        names = Dir.children(tmp).sort!
        names.should contain("app.db")
        names.should contain("app.db-wal")
        names.should contain("app.db-shm")

        # checkpoint(truncate) empties the WAL file (ftruncate on its descriptor)
        db.checkpoint(:truncate).busy.should be_false
        File.size(File.join(tmp, "app.db-wal")).should eq(0)
      end
      status.try(&.success?).should be_true
    end
  end

  it_on_capsicum "lets a reader and the writer work at once and shows a stable snapshot" do
    SqliteSpecSupport.with_dir do |_tmp, dir|
      status = SqliteSpecSupport.in_sandbox(SqliteSpecSupport.config_for(dir), extra: 1) do |writer, _pd, others|
        reader = others.first
        writer.execute("add", {"body" => "one", "author" => "x"})
        reader.transaction(:read) do |tx|
          tx.scalar(Int64, "count").should eq(1)
          writer.execute("add", {"body" => "two", "author" => "x"}).changes.should eq(1) # not blocked
          writer.scalar(Int64, "count").should eq(2)
          tx.scalar(Int64, "count").should eq(1) # the reader still sees its snapshot
        end
        reader.scalar(Int64, "count").should eq(2)
      end
      status.try(&.success?).should be_true
    end
  end

  it_on_capsicum "can be read by other processes while the service writes (shared -shm)" do
    SqliteSpecSupport.with_dir do |tmp, dir|
      config = SqliteSpecSupport.config_for(dir)
      status = SqliteSpecSupport.in_sandbox(config) do |db, _pd|
        db.execute("add", {"body" => "first", "author" => "x"})

        # a second connection in this (unsandboxed) process
        reader = SqbSvc::Connection.new(File.join(tmp, "app.db"), true, config)
        begin
          reader.scalar_int("SELECT count(*) FROM notes").should eq(1)
          db.execute("add", {"body" => "second", "author" => "x"})
          reader.scalar_int("SELECT count(*) FROM notes").should eq(2)
        ensure
          reader.close
        end

        # an unprivileged sqlite3 process
        if cli = Process.find_executable("sqlite3")
          captured = IO::Memory.new
          Process.run(cli, ["-readonly", File.join(tmp, "app.db"), "SELECT count(*) FROM notes"], output: captured).success?.should be_true
          captured.to_s.strip.should eq("2")
          db.execute("add", {"body" => "third", "author" => "x"}).changes.should eq(1)
        end
      end
      status.try(&.success?).should be_true
    end
  end

  it_on_capsicum "recovers after SIGKILL in the middle of a write transaction" do
    SqliteSpecSupport.with_dir do |tmp, dir|
      config = SqliteSpecSupport.config_for(dir)
      status = SqliteSpecSupport.in_sandbox(config) do |db, pd|
        db.execute("add", {"body" => "committed", "author" => "x"})
        db.api.begin_tx("write")
        db.execute("add", {"body" => "uncommitted", "author" => "x"})
        File.size(File.join(tmp, "app.db-wal")).should be > 0
        pd.kill(Signal::KILL)
      end
      status.not_nil!.success?.should be_false
      status.not_nil!.signal_exit?.should be_true

      # the log and the shared-memory file of the dead process are still there
      File.exists?(File.join(tmp, "app.db-wal")).should be_true
      File.exists?(File.join(tmp, "app.db-shm")).should be_true

      status = SqliteSpecSupport.in_sandbox(config) do |db, _pd|
        db.rows("all").map(&.string("body")).should eq(["committed"])
        db.execute("add", {"body" => "after", "author" => "x"}).changes.should eq(1)
      end
      status.try(&.success?).should be_true

      check = SqbSvc::Connection.new(File.join(tmp, "app.db"), true, config)
      begin
        check.scalar_int("SELECT count(*) FROM notes").should eq(2)
      ensure
        check.close
      end
    end
  end

  it_on_capsicum "runs the statement time limit and the caps after cap_enter" do
    SqliteSpecSupport.with_dir do |_tmp, dir|
      config = SqliteSpecSupport.config_for(dir)
      config.statement_timeout = 150.milliseconds
      status = SqliteSpecSupport.in_sandbox(config) do |db, _pd|
        expect_raises(SqbApi::TimedOut) { db.rows("bomb") }
        db.api.run("series", SqbSvc::Params.none).rows.size.should eq(100)
        expect_raises(SqbApi::TooLarge) { db.execute("blob_add", [Bytes.new(300_000)]) }
        expect_raises(SqbApi::NotFound) { db.rows("nope") }
      end
      status.try(&.success?).should be_true
    end
  end
end
