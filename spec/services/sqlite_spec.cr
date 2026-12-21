require "./sqlite_support"

private alias SqSvc = FreeBSD::Services::Sqlite
private alias SqApi = FreeBSD::Services::Sqlite::Api

private def sq_adhoc_read : SqSvc::AdHoc
  SqSvc::AdHoc.new(tables: {"notes" => nil, "secrets" => ["id"] of String})
end

describe "FreeBSD::Services::Sqlite" do
  describe "named statements" do
    it_on_capsicum "runs writes and reads with positional and named parameters" do
      SqliteSpecSupport.with_env do |_env, db|
        r = db.execute("add", {"body" => "hello", "author" => "ann"})
        r.changes.should eq(1)
        r.last_insert_rowid.should eq(1)
        db.execute("add", {":body" => "world", "author" => "bob"}).last_insert_rowid.should eq(2)

        bodies = [] of String
        db.query("by_author", ["ann"]) { |row| bodies << row.string("body") }
        bodies.should eq(["hello"])
        db.scalar(Int64, "count").should eq(2)
        db.rows("all").map(&.string("author")).should eq(["ann", "bob"])
      end
    end

    it_on_capsicum "maps null, integer, real, text, blob and empty values" do
      SqliteSpecSupport.with_env do |_env, db|
        row = db.rows("types").first
        row["n"].should be_nil
        row.int("i").should eq(42)
        row.float("r").should eq(1.5)
        row.string("t").should eq("txt")
        row.bytes("b").should eq(Bytes[1, 2])
        row.string("e").should eq("")
        row.bytes("z").should eq(Bytes.empty)

        # values travel both ways, including NUL bytes in text and empty blobs
        db.scalar("echo", ["a\0b"]).should eq("a\0b")
        db.scalar("echo", [Bytes.empty]).should eq(Bytes.empty)
        db.scalar("echo", [Int64::MIN]).should eq(Int64::MIN)
        db.scalar("echo", [-0.25]).should eq(-0.25)
        db.scalar("echo", [nil]).should be_nil
      end
    end

    it_on_capsicum "refuses unknown names and a wrong parameter count" do
      SqliteSpecSupport.with_env do |_env, db|
        expect_raises(SqApi::NotFound) { db.rows("nope") }
        expect_raises(SqApi::BadRequest) { db.rows("by_author", [] of String) }
        expect_raises(SqApi::BadRequest) { db.execute("add", {"nobody" => "x"}) }
      end
    end

    it_on_capsicum "does not let a parameter change the statement" do
      SqliteSpecSupport.with_env do |_env, db|
        db.execute("add", {"body" => "keep", "author" => "ann"})
        evil = "x'; DELETE FROM notes; --"
        db.rows("by_author", [evil]).should be_empty
        db.execute("add", {"body" => evil, "author" => evil})
        db.scalar(Int64, "count").should eq(2)
        db.rows("by_author", [evil]).first.string("body").should eq(evil)
      end
    end

    it_on_capsicum "refuses a configured read statement that writes" do
      SqliteSpecSupport.with_env do |_env, db|
        db.execute("add", {"body" => "keep", "author" => "ann"})
        expect_raises(SqApi::Denied) { db.rows("evil_write") }
        db.scalar(Int64, "count").should eq(1)
      end
    end

    it_on_capsicum "raises declared constraint errors without SQL text" do
      SqliteSpecSupport.with_env do |_env, db|
        db.execute("uniq_add", ["a"])
        ex = expect_raises(SqApi::Constraint) { db.execute("uniq_add", ["a"]) }
        ex.kind.should eq("unique")
        ex.code.should eq(2067)
        ex.message.to_s.should_not contain("INSERT")
        ex2 = expect_raises(SqApi::Constraint) { db.execute("add", {"body" => nil, "author" => "x"}) }
        ex2.kind.should eq("not_null")
      end
    end

    it_on_capsicum "keeps SQLite messages from the client unless expose_errors" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) {
        c.statements["broken"] = SqSvc::Statement.read("SELECT nosuchcolumn FROM notes")
      }) do |_env, db|
        ex = expect_raises(SqApi::SqlError) { db.rows("broken") }
        ex.detail.should be_nil
      end
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) {
        c.statements["broken"] = SqSvc::Statement.read("SELECT nosuchcolumn FROM notes")
        c.expose_errors = true
      }) do |_env, db|
        ex = expect_raises(SqApi::SqlError) { db.rows("broken") }
        ex.detail.to_s.should contain("nosuchcolumn")
      end
    end

    it_on_capsicum "denies everything with an empty configuration" do
      tmp = File.tempname("sqlite_svc", "")
      Dir.mkdir(tmp)
      dir = FreeBSD::Capsicum.register_sqlite_dir(tmp)
      core = SqSvc::Core.new(SqSvc::Config.new(dir, "app.db"))
      begin
        db, _edge = SqliteSpecSupport.connect(SqSvc::Server.new(core))
        client = SqSvc::Client.new(db.api)
        expect_raises(SqApi::NotFound) { client.rows("anything") }
        expect_raises(SqApi::Denied) { client.exec("SELECT 1") }
        expect_raises(SqApi::Denied) { client.checkpoint }
        expect_raises(SqApi::Denied) { client.optimize }
        expect_raises(SqApi::Denied) { client.integrity_check }
        expect_raises(SqApi::Denied) { client.user_version }
        client.close
      ensure
        core.close
        FreeBSD::Capsicum.unregister_directory(dir)
        dir.close
        FileUtils.rm_rf(tmp)
      end
    end
  end

  describe "ad-hoc SQL" do
    it_on_capsicum "reads allowed tables and columns only" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) { c.adhoc = sq_adhoc_read }) do |_env, db|
        db.execute("add", {"body" => "hi", "author" => "ann"})
        db.exec("SELECT body, upper(author) AS a FROM notes WHERE id = ?", [1]).rows.should eq([["hi", "ANN"] of SqSvc::Value])
        db.exec("SELECT count(*) FROM notes").rows.first.first.should eq(1)
        db.exec("SELECT id FROM secrets").rows.size.should eq(1)
        expect_raises(SqApi::Denied) { db.exec("SELECT token FROM secrets") }
        expect_raises(SqApi::Denied) { db.exec("SELECT * FROM secrets") }
        expect_raises(SqApi::Denied) { db.exec("SELECT * FROM uniq") }
        expect_raises(SqApi::Denied) { db.exec("SELECT * FROM sqlite_master") }
      end
    end

    it_on_capsicum "denies ATTACH, PRAGMA, load_extension, writes and DDL by default" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) { c.adhoc = sq_adhoc_read }) do |env, db|
        [
          "ATTACH DATABASE '/tmp/evil.db' AS evil",
          "DETACH DATABASE main",
          "PRAGMA journal_mode = DELETE",
          "PRAGMA writable_schema = ON",
          "SELECT load_extension('/tmp/evil.so')",
          "INSERT INTO notes (body) VALUES ('x')",
          "UPDATE notes SET body = 'x'",
          "DELETE FROM notes",
          "CREATE TABLE t (a)",
          "DROP TABLE notes",
          "ALTER TABLE notes ADD COLUMN c",
          "CREATE VIRTUAL TABLE v USING fts5(a)",
          "BEGIN",
          "COMMIT",
          "SAVEPOINT a",
          "VACUUM",
          "SELECT readfile('/etc/passwd')",
          "SELECT fts3_tokenizer('x')",
        ].each do |sql|
          db.exec(sql)
          fail "#{sql} was not refused"
        rescue SqApi::Denied | SqApi::BadRequest | SqApi::SqlError
        end
        File.exists?(File.join(env.tmp, "evil.db")).should be_false
        db.scalar(Int64, "count").should eq(0)
        expect_raises(SqApi::BadRequest) { db.exec("SELECT 1; SELECT 2") }
      end
    end

    it_on_capsicum "writes and does DDL only when allowed" do
      adhoc = SqSvc::AdHoc.new(tables: ["notes", "extra"], writable: ["notes", "extra"], ddl: true)
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) { c.adhoc = adhoc }) do |_env, db|
        db.exec("CREATE TABLE extra (a INTEGER)")
        db.exec("INSERT INTO extra VALUES (7)").changes.should eq(1)
        db.exec("INSERT INTO notes (body) VALUES (?)", ["via-adhoc"]).changes.should eq(1)
        db.exec("SELECT a FROM extra").rows.should eq([[7_i64] of SqSvc::Value])
        expect_raises(SqApi::Denied) { db.exec("INSERT INTO secrets (token) VALUES ('x')") }
        expect_raises(SqApi::Denied) { db.exec("PRAGMA user_version = 9") }
        expect_raises(SqApi::Denied) { db.exec("ATTACH ':memory:' AS m") }
        expect_raises(SqApi::Denied) { db.exec("VACUUM") }
      end
    end

    it_on_capsicum "limits function use to the allow-list" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) {
        c.adhoc = SqSvc::AdHoc.new(tables: ["notes"], functions: ["length"])
      }) do |_env, db|
        db.exec("SELECT length('abc')").rows.first.first.should eq(3)
        expect_raises(SqApi::Denied) { db.exec("SELECT upper('abc')") }
      end
    end

    it_on_capsicum "stops a statement bomb at the time limit" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) {
        c.adhoc = sq_adhoc_read
        c.statement_timeout = 150.milliseconds
      }) do |_env, db|
        started = Time.instant
        expect_raises(SqApi::TimedOut) { db.rows("bomb") }
        (Time.instant - started).should be < 2.seconds
        expect_raises(SqApi::TimedOut) do
          db.exec("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c")
        end
        # the service is still fine
        db.scalar(Int64, "count").should eq(0)
      end
    end

    it_on_capsicum "refuses oversize SQL and too many parameters" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) { c.adhoc = sq_adhoc_read }) do |_env, db|
        expect_raises(SqApi::TooLarge) { db.exec("SELECT 1 " + " " * 9000) }
        expect_raises(SqApi::TooLarge) { db.rows("echo", Array.new(101, &.to_i64)) }
      end
    end
  end

  describe "caps" do
    it_on_capsicum "cuts results at max_rows and pages them with a cursor" do
      SqliteSpecSupport.with_env do |_env, db|
        result = db.api.run("series", SqSvc::Params.none)
        result.rows.size.should eq(100)
        result.more.should be_true
        expect_raises(SqSvc::TruncatedError) { db.rows("series") }

        seen = 0_i64
        db.each("series", page: 700) { |row| seen += row.int("x") }
        seen.should eq((1..5000).sum.to_i64)
      end
    end

    it_on_capsicum "cuts results at the byte cap and refuses oversize blobs" do
      SqliteSpecSupport.with_env do |_env, db|
        chunk = Bytes.new(100_000) { |i| (i % 251).to_u8 }
        20.times { db.execute("blob_add", [chunk]) }
        result = db.api.run("blobs", SqSvc::Params.none)
        result.rows.size.should be < 20
        result.rows.size.should be >= 1
        result.more.should be_true
        total = 0
        db.each("blobs", page: 20) { |row| row.bytes("data").should eq(chunk); total += 1 }
        total.should eq(20)

        expect_raises(SqApi::TooLarge) { db.execute("blob_add", [Bytes.new(300_000)]) }
        expect_raises(SqApi::TooLarge) { db.execute("add", {"body" => "x" * 300_000, "author" => "a"}) }
        db.scalar(Int64, "count").should eq(0)
      end
    end

    it_on_capsicum "limits open cursors per client and reports unknown ones" do
      SqliteSpecSupport.with_env do |_env, db|
        ids = Array.new(4) { db.api.open_cursor("all", SqSvc::Params.none) }
        expect_raises(SqApi::TooLarge) { db.api.open_cursor("all", SqSvc::Params.none) }
        ids.each { |id| db.api.close_cursor(id) }
        db.api.open_cursor("all", SqSvc::Params.none) # slot free again
        expect_raises(SqApi::NotFound) { db.api.fetch(9999_i64, 10) }
        expect_raises(SqApi::BadRequest) { db.api.open_cursor("add", SqSvc::Params.none) }
      end
    end

    it_on_capsicum "ends an idle cursor at the cursor time limit" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) { c.cursor_timeout = 100.milliseconds }) do |_env, db|
        id = db.api.open_cursor("all", SqSvc::Params.none)
        sleep 300.milliseconds
        expect_raises(SqApi::TimedOut) { db.api.fetch(id, 1) }
        expect_raises(SqApi::NotFound) { db.api.fetch(id, 1) }
      end
    end
  end

  describe "transactions" do
    it_on_capsicum "commits, rolls back and reads its own writes" do
      SqliteSpecSupport.with_env do |_env, db|
        db.transaction do |tx|
          tx.execute("add", {"body" => "a", "author" => "x"})
          tx.scalar(Int64, "count").should eq(1)
        end
        db.scalar(Int64, "count").should eq(1)

        expect_raises(Exception, "boom") do
          db.transaction do |tx|
            tx.execute("add", {"body" => "b", "author" => "x"})
            raise "boom"
          end
        end
        db.scalar(Int64, "count").should eq(1)
        expect_raises(SqApi::BadRequest) { db.api.commit }
        db.api.rollback # no transaction: harmless
      end
    end

    it_on_capsicum "refuses writes in a read transaction" do
      SqliteSpecSupport.with_env do |_env, db|
        db.transaction(:read) do |tx|
          expect_raises(SqApi::ReadOnly) { tx.execute("add", {"body" => "a", "author" => "x"}) }
        end
        expect_raises(SqApi::BadRequest) { db.api.begin_tx("sideways") }
      end
    end

    it_on_capsicum "rolls back when the client disconnects" do
      SqliteSpecSupport.with_env do |env, db|
        other = env.client
        db.api.begin_tx("write")
        db.execute("add", {"body" => "lost", "author" => "x"})
        # a second client must wait for the write lock...
        expect_raises(SqApi::Busy) { other.execute("add", {"body" => "blocked", "author" => "y"}) }
        db.close
        sleep 100.milliseconds
        # ...and gets it once the first one is gone; its data is not there
        other.execute("add", {"body" => "kept", "author" => "y"}).changes.should eq(1)
        other.rows("all").map(&.string("body")).should eq(["kept"])
      end
    end

    it_on_capsicum "ends a transaction at the transaction time limit" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) { c.transaction_timeout = 150.milliseconds }) do |env, db|
        other = env.client
        db.api.begin_tx("write")
        db.execute("add", {"body" => "late", "author" => "x"})
        sleep 400.milliseconds
        other.execute("add", {"body" => "ok", "author" => "y"}).changes.should eq(1)
        expect_raises(SqApi::TimedOut) { db.api.commit }
        db.rows("all").map(&.string("body")).should eq(["ok"])
      end
    end

    it_on_capsicum "serves a read transaction a stable snapshot while another client commits" do
      SqliteSpecSupport.with_env do |env, reader|
        writer = env.client
        writer.execute("add", {"body" => "one", "author" => "x"})
        reader.transaction(:read) do |tx|
          tx.scalar(Int64, "count").should eq(1)
          writer.execute("add", {"body" => "two", "author" => "x"}) # not blocked by the reader
          writer.scalar(Int64, "count").should eq(2)
          tx.scalar(Int64, "count").should eq(1) # still the old snapshot
        end
        reader.scalar(Int64, "count").should eq(2) # a new read sees the commit
      end
    end

    it_on_capsicum "keeps a cursor's snapshot while the writer commits" do
      SqliteSpecSupport.with_env do |env, reader|
        writer = env.client
        3.times { |i| writer.execute("add", {"body" => "n#{i}", "author" => "x"}) }
        id = reader.api.open_cursor("all", SqSvc::Params.none)
        first = reader.api.fetch(id, 1)
        first.rows.size.should eq(1)
        writer.execute("add", {"body" => "late", "author" => "x"})
        rest = reader.api.fetch(id, 100)
        (first.rows.size + rest.rows.size).should eq(3)
        reader.rows("all").size.should eq(4)
      end
    end
  end

  describe "maintenance" do
    it_on_capsicum "reports user_version and runs migrations once" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) { c.allow_user_version = true }) do |env, db|
        db.user_version.should eq(2)
        env.server.apply_migrations(SqliteSpecSupport::MIGRATIONS).should eq(2) # nothing runs twice
        env.server.apply_migrations(SqliteSpecSupport::MIGRATIONS + ["CREATE TABLE later (a)"]).should eq(3)
        db.user_version.should eq(3)
        expect_raises(SqSvc::MigrationError) { env.server.apply_migrations(SqliteSpecSupport::MIGRATIONS + ["CREATE TABLE later (a)", "SELEKT"]) }
        db.user_version.should eq(3)
      end
    end

    it_on_capsicum "checkpoints in every mode behind its flag and checks integrity" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) {
        c.allow_checkpoint = true
        c.allow_optimize = true
        c.allow_integrity_check = true
        c.wal_autocheckpoint = 0 # no automatic checkpoints: the explicit ones do all the work
      }) do |_env, db|
        10.times { |i| db.execute("add", {"body" => "n#{i}", "author" => "x"}) }
        passive = db.checkpoint(:passive)
        passive.busy.should be_false
        passive.log.should be > 0
        passive.checkpointed.should eq(passive.log)
        db.execute("add", {"body" => "more", "author" => "x"})
        full = db.checkpoint(:full)
        full.checkpointed.should eq(full.log)
        db.execute("add", {"body" => "more", "author" => "x"})
        db.checkpoint(:restart).busy.should be_false
        db.execute("add", {"body" => "more", "author" => "x"})
        db.checkpoint(:truncate).busy.should be_false
        expect_raises(SqApi::BadRequest) { db.api.checkpoint("sideways") }
        db.optimize
        db.integrity_check.should be_true
      end
    end

    it_on_capsicum "reports a checkpoint blocked by a reader as busy" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) { c.allow_checkpoint = true; c.busy_timeout = 20.milliseconds }) do |env, db|
        reader = env.client
        db.execute("add", {"body" => "a", "author" => "x"})
        reader.transaction(:read) do |tx|
          tx.scalar(Int64, "count")
          db.execute("add", {"body" => "b", "author" => "x"})
          db.checkpoint(:truncate).busy.should be_true
        end
        db.checkpoint(:truncate).busy.should be_false
      end
    end
  end

  describe "WAL" do
    it_on_capsicum "keeps the WAL small with automatic checkpoints and journal_size_limit" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) {
        c.wal_autocheckpoint = 10
        c.journal_size_limit = 64 * 1024
      }) do |env, db|
        chunk = Bytes.new(8000)
        60.times { db.execute("blob_add", [chunk]) }
        env.server.core.wal_bytes.should be < 512 * 1024
      end
    end

    it_on_capsicum "refuses writes while a long reader holds the WAL above max_wal_bytes, then recovers" do
      SqliteSpecSupport.with_env(->(c : SqSvc::Config) {
        c.wal_autocheckpoint = 10
        c.max_wal_bytes = 256 * 1024
        c.busy_timeout = 20.milliseconds
      }) do |env, db|
        reader = env.client
        db.execute("add", {"body" => "a", "author" => "x"})
        chunk = Bytes.new(60_000)
        refused = false
        reader.transaction(:read) do |tx|
          tx.scalar(Int64, "count")
          20.times do
            db.execute("blob_add", [chunk])
          rescue ex : SqApi::TooLarge
            ex.what.should eq("wal")
            refused = true
            break
          end
        end
        refused.should be_true
        # the reader is gone: the next write cuts the log back and goes through
        db.execute("blob_add", [chunk]).changes.should eq(1)
        env.server.core.wal_bytes.should be < 256 * 1024
      end
    end

    it_on_capsicum "lets another process read while the service writes" do
      cli = Process.find_executable("sqlite3")
      next unless cli
      SqliteSpecSupport.with_env do |env, db|
        db.execute("add", {"body" => "from-service", "author" => "x"})
        File.exists?(File.join(env.tmp, "app.db-wal")).should be_true
        File.exists?(File.join(env.tmp, "app.db-shm")).should be_true
        count = IO::Memory.new
        status = Process.run(cli, ["-readonly", File.join(env.tmp, "app.db"), "SELECT body FROM notes"], output: count)
        status.success?.should be_true
        count.to_s.strip.should eq("from-service")

        # ... and the service keeps writing while that process holds a read open
        db.execute("add", {"body" => "second", "author" => "x"}).changes.should eq(1)
        db.scalar(Int64, "count").should eq(2)
      end
    end
  end

  describe "hardening" do
    it_on_capsicum "does not let one session serve two edges" do
      SqliteSpecSupport.with_env do |env, _db|
        a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
        session = SqSvc::Server.new(env.server.core)
        FreeBSD::Privsep::Edge.new(UNIXSocket.pair(Socket::Type::SEQPACKET).last, peer: "app", local: "db", dispatcher: session).start
        expect_raises(SqSvc::Error) do
          FreeBSD::Privsep::Edge.new(b, peer: "app", local: "db", dispatcher: session).start
        end
        a.close
      end
    end
  end
end
