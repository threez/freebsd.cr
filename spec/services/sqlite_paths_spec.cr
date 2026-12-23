require "./sqlite_support"

# Branch-complete specs for the SQLite service: hostile and malformed input,
# limits at the edge, configuration mistakes, session life cycle.

private alias PSvc = FreeBSD::Services::Sqlite
private alias PApi = FreeBSD::Services::Sqlite::Api
private alias PAction = FreeBSD::Services::Sqlite::Native::Action

private LOOPING_WRITE = "INSERT INTO notes (body) WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT 'a' FROM c"

# An in-process server over its own directory. `migrations` default to the
# shared test schema.
private def with_server(migrations : Array(String) = SqliteSpecSupport::MIGRATIONS,
                        configure : PSvc::Config -> = ->(_c : PSvc::Config) { },
                        & : PSvc::Core, PSvc::Client, String ->) : Nil
  SqliteSpecSupport.with_dir do |tmp, dir|
    config = SqliteSpecSupport.config_for(dir)
    config.statements["loop_write"] = PSvc::Statement.write(LOOPING_WRITE)
    config.statements["loop_ret"] = PSvc::Statement.write(LOOPING_WRITE + " RETURNING id", max_rows: 5)
    config.statements["at"] = PSvc::Statement.write("INSERT INTO notes (body, author) VALUES (@b, $a)")
    config.statements["echo2"] = PSvc::Statement.read("SELECT ?1, ?1")
    config.statements["returning_many"] = PSvc::Statement.write("INSERT INTO notes (body) SELECT ?1 FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c LIMIT 5) SELECT x FROM c) RETURNING id", max_rows: 2)
    configure.call(config)
    core = PSvc::Core.new(config)
    core.apply_migrations(migrations)
    client, edge = SqliteSpecSupport.connect(PSvc::Server.new(core))
    begin
      yield core, client, tmp
    ensure
      client.close rescue nil
      edge.close rescue nil
      core.close
    end
  end
end

# BadRequest carries its fixed reason phrase in `reason` (the message is the class).
private def bad_request(reason : Regex, & : ->) : Nil
  ex = expect_raises(PApi::BadRequest) { yield }
  ex.reason.should match(reason)
end

private def adhoc_config(**opts) : PSvc::Config -> Nil
  ->(c : PSvc::Config) { c.adhoc = PSvc::AdHoc.new(**opts); nil }
end

describe "SQLite service paths" do
  describe "Config" do
    it_on_capsicum "refuses every bad setting" do
      SqliteSpecSupport.with_dir do |_tmp, dir|
        base = -> { SqliteSpecSupport.config_for(dir) }
        base.call.validate!
        ["", "a/b", ".hidden", "../x"].each do |name|
          cfg = base.call
          cfg.database = name
          expect_raises(PSvc::ConfigError, /plain file name/) { cfg.validate! }
        end
        {1023, 900 * 1024 + 1}.each do |n|
          cfg = base.call
          cfg.max_reply_bytes = n
          expect_raises(PSvc::ConfigError, /max_reply_bytes/) { cfg.validate! }
        end
        {0, 512 * 1024}.each do |n|
          cfg = base.call
          cfg.max_value_bytes = n
          expect_raises(PSvc::ConfigError, /max_value_bytes/) { cfg.validate! }
        end
        cfg = base.call
        cfg.synchronous = "off; DROP"
        expect_raises(PSvc::ConfigError, /synchronous/) { cfg.validate! }
        cfg = base.call
        cfg.max_readers = 0
        expect_raises(PSvc::ConfigError, /max_readers/) { cfg.validate! }
        cfg = base.call
        cfg.statements[""] = PSvc::Statement.read("SELECT 1")
        expect_raises(PSvc::ConfigError, /empty/) { cfg.validate! }
        cfg = base.call
        cfg.statements["big"] = PSvc::Statement.read("SELECT 1", max_rows: 100_001)
        expect_raises(PSvc::ConfigError, /reply cap/) { cfg.validate! }
        expect_raises(PSvc::ConfigError) { PSvc::Core.new(cfg) }
        expect_raises(PSvc::ConfigError, /max_rows/) { PSvc::Statement.read("SELECT 1", max_rows: 0) }
        expect_raises(PSvc::ConfigError, /max_rows/) { PSvc::AdHoc.new(max_rows: 0) }
      end
    end

    it_on_capsicum "describes the ad-hoc policy" do
      a = PSvc::AdHoc.new(tables: {"Notes" => ["ID"] of String, "all" => nil}, writable: ["NOTES"], functions: ["Abs"])
      a.tables.should eq({"notes" => ["id"], "all" => nil})
      a.writable.should eq(Set{"notes"})
      a.functions.should eq(Set{"abs"})
      a.writes?.should be_true
      PSvc::AdHoc.new(tables: ["T"]).tables.should eq({"t" => nil})
      PSvc::AdHoc.new.writes?.should be_false
      PSvc::AdHoc.new(ddl: true).writes?.should be_true
    end
  end

  describe "Core" do
    it_on_capsicum "refuses a database that is a directory or not a database" do
      SqliteSpecSupport.with_dir do |tmp, dir|
        Dir.mkdir(File.join(tmp, "sub"))
        cfg = SqliteSpecSupport.config_for(dir)
        cfg.database = "sub"
        expect_raises(PSvc::ConfigError, /cannot open/) { PSvc::Core.new(cfg) }

        File.write(File.join(tmp, "junk.db"), "this is not a database file at all, " * 20)
        cfg = SqliteSpecSupport.config_for(dir)
        cfg.database = "junk.db"
        expect_raises(Exception) { PSvc::Core.new(cfg) }
      end
    end

    it_on_capsicum "runs without a heap limit, closes twice and reports state" do
      with_server(configure: ->(c : PSvc::Config) { c.hard_heap_limit = 0_i64 }) do |core, client, _tmp|
        client.scalar(Int64, "count").should eq(0)
        core.closed?.should be_false
        core.writer_owner.should be_nil
        core.writer.closed?.should be_false
        core.close
        core.close
        core.closed?.should be_true
        core.writer.closed?.should be_true
      end
    end

    it_on_capsicum "fails cleanly when the heap limit is too small to start" do
      SqliteSpecSupport.with_dir do |_tmp, dir|
        failed = 0
        begin
          (1..14).each do |i|
            cfg = SqliteSpecSupport.config_for(dir)
            cfg.hard_heap_limit = i * 5000_i64
            begin
              PSvc::Core.new(cfg).close
            rescue PSvc::ConfigError | PApi::TooLarge
              failed += 1
            end
          end
        ensure
          PSvc::Native.hard_heap_limit64(0_i64) # process wide: do not leave the tiny one
        end
        failed.should be > 0
      end
    end

    it_on_capsicum "keeps a migration that ends its own transaction out of the version" do
      with_server do |core, _client, _tmp|
        expect_raises(PSvc::MigrationError, /migration 3 failed/) do
          core.apply_migrations(SqliteSpecSupport::MIGRATIONS + ["CREATE TABLE a (x); COMMIT; SELEKT"])
        end
        expect_raises(PSvc::MigrationError, /migration 3 failed/) do
          core.apply_migrations(SqliteSpecSupport::MIGRATIONS + ["COMMIT"])
        end
        # a failing step later in the list does not undo earlier ones
        core.apply_migrations(SqliteSpecSupport::MIGRATIONS + ["CREATE TABLE ok3 (x)"]).should eq(3)
      end
    end

    it_on_capsicum "re-enters the write lock for its owner and bounds the reader pool" do
      with_server(configure: ->(c : PSvc::Config) { c.max_readers = 1; c.busy_timeout = 20.milliseconds }) do |core, _client, _tmp|
        a = PSvc::Server.new(core)
        b = PSvc::Server.new(core)
        w = core.acquire_writer(a)
        core.acquire_writer(a).should be(w)
        core.writer_owner.should be(a)
        expect_raises(PApi::Busy) { core.acquire_writer(b) }
        core.release_writer(b) # not the owner: nothing happens
        core.writer_owner.should be(a)
        core.release_writer(a)
        core.writer_owner.should be_nil

        r = core.acquire_reader
        expect_raises(PApi::Busy) { core.acquire_reader }
        r.exec("BEGIN") # released inside a transaction: rolled back
        core.release_reader(r)
        r.autocommit?.should be_true
        core.acquire_reader.should be(r)
      end
    end

    it_on_capsicum "applies migrations on first use of a Service and closes it on failure" do
      SqliteSpecSupport.with_dir do |_tmp, dir|
        ok = PSvc::Service.new(migrations: ["CREATE TABLE t (a)"]) { SqliteSpecSupport.config_for(dir) }
        ok.open?.should be_false
        ok.open.should be(ok)
        ok.open?.should be_true
        ok.core.writer.closed?.should be_false
        ok.factory.should_not be_nil
        ok.close
        ok.open?.should be_false
      end
      SqliteSpecSupport.with_dir do |_tmp, dir|
        bad = PSvc::Service.new(migrations: ["SELEKT"]) { SqliteSpecSupport.config_for(dir) }
        expect_raises(PSvc::MigrationError) { bad.open }
        bad.open?.should be_false
      end
    end

    it_on_capsicum "serves a Server built from a Config" do
      SqliteSpecSupport.with_dir do |_tmp, dir|
        server = PSvc::Server.new(SqliteSpecSupport.config_for(dir))
        server.config.database.should eq("app.db")
        server.apply_migrations(SqliteSpecSupport::MIGRATIONS).should eq(2)
        server.close
        server.core.closed?.should be_true
      end
    end
  end

  describe "Connection and Policy" do
    it_on_capsicum "maps result codes to declared errors" do
      t = ->(rc : Int32, ext : Int32) { PSvc::Connection.translate(rc, ext, nil) }
      t.call(PSvc::Native::BUSY, 5).should be_a(PApi::Busy)
      t.call(PSvc::Native::LOCKED, 6).should be_a(PApi::Busy)
      t.call(PSvc::Native::READONLY, 8).should be_a(PApi::ReadOnly)
      t.call(PSvc::Native::TOOBIG, 18).should be_a(PApi::TooLarge)
      t.call(PSvc::Native::NOMEM, 7).as(PApi::TooLarge).what.should eq("memory")
      t.call(PSvc::Native::INTERRUPT, 9).should be_a(PApi::TimedOut)
      t.call(PSvc::Native::AUTH, 23).should be_a(PApi::Denied)
      t.call(1, 1).as(PApi::SqlError).detail.should be_nil
      PSvc::Connection.translate(1, 1, "boom").as(PApi::SqlError).detail.should eq("boom")
      {275 => "check", 787 => "foreign_key", 1299 => "not_null", 1555 => "primary_key", 2067 => "unique", 531 => "other"}.each do |ext, kind|
        t.call(PSvc::Native::CONSTRAINT, ext).as(PApi::Constraint).kind.should eq(kind)
      end
    end

    it_on_capsicum "decides every authorizer action, also with missing names" do
      adhoc = PSvc::AdHoc.new(tables: {"notes" => ["id"] of String, "free" => nil}, writable: ["notes"], functions: ["abs"])
      p = PSvc::Policy.new(adhoc)
      ok = PSvc::Native::AUTH_OK
      deny = PSvc::Native::AUTH_DENY
      p.check(PAction::SELECT, nil, nil, nil, nil).should eq(ok)
      p.check(PAction::READ, "notes", "id", "main", nil).should eq(ok)
      p.check(PAction::READ, "notes", "", "main", nil).should eq(ok)
      p.check(PAction::READ, "notes", nil, "main", nil).should eq(ok)
      p.check(PAction::READ, "free", "anything", "main", nil).should eq(ok)
      p.check(PAction::READ, "cte", "x", nil, nil).should eq(ok)
      p.denied?.should be_false
      p.check(PAction::FUNCTION, nil, "ABS", nil, nil).should eq(ok)
      p.check(PAction::READ, nil, "id", "main", nil).should eq(deny)
      p.denied?.should be_true
      p.check(PAction::READ, "notes", "body", "main", nil).should eq(deny)
      p.check(PAction::READ, "secrets", "id", "main", nil).should eq(deny)
      p.check(PAction::READ, "sqlite_master", "sql", "main", nil).should eq(deny)
      p.check(PAction::FUNCTION, nil, nil, nil, nil).should eq(deny)
      p.check(PAction::FUNCTION, nil, "load_extension", nil, nil).should eq(deny)
      p.check(PAction::INSERT, "notes", nil, "main", nil).should eq(ok)
      p.check(PAction::UPDATE, nil, "body", "main", nil).should eq(deny)
      p.check(PAction::DELETE, "secrets", nil, "main", nil).should eq(deny)
      p.check(PAction::INSERT, "sqlite_master", nil, "main", nil).should eq(deny)
      p.check(PAction::CREATE_TABLE, "t", nil, "main", nil).should eq(deny)
      p.check(PAction::PRAGMA, "user_version", "5", nil, nil).should eq(deny)
      p.check(PAction::ATTACH, "/etc/passwd", nil, nil, nil).should eq(deny)
      p.check(9999, nil, nil, nil, nil).should eq(deny)
      p.seen.should eq(21)
      ddl = PSvc::Policy.new(PSvc::AdHoc.new(ddl: true))
      ddl.check(PAction::CREATE_TABLE, "t", nil, "main", nil).should eq(ok)
      ddl.check(PAction::READ, "sqlite_master", "sql", "main", nil).should eq(ok)
      ddl.check(PAction::INSERT, "sqlite_master", nil, "main", nil).should eq(ok)
      ddl.check(PAction::DROP_TABLE, "t", nil, "main", nil).should eq(ok)
    end

    it_on_capsicum "handles a connection on its own: open errors, empty results, double close" do
      SqliteSpecSupport.with_dir do |tmp, dir|
        config = SqliteSpecSupport.config_for(dir)
        # a read-only open of a file that is not there
        expect_raises(PSvc::ConfigError, /cannot open/) do
          PSvc::Connection.new(File.join(tmp, "missing.db"), true, config)
        end
        path = File.join(tmp, "app.db")
        conn = PSvc::Connection.new(path, false, config, restricted: false)
        conn.over_deadline?.should be_false # no deadline set
        conn.timed(1.second) { conn.over_deadline?.should be_false }
        conn.timed(-1.second) { conn.over_deadline?.should be_true }
        conn.closed?.should be_false
        conn.exec("CREATE TABLE t (a)")
        expect_raises(PApi::SqlError) { conn.scalar_int("SELECT a FROM t") }
        expect_raises(PApi::SqlError) { conn.scalar_text("SELECT a FROM t") }
        # an error with nothing recorded on the handle falls back to the code
        conn.error(PSvc::Native::BUSY).should be_a(PApi::Busy)
        conn.busy_timeout = 5.milliseconds
        stmt = conn.prepare("SELECT 1")
        stmt.pending?.should be_false
        stmt.close
        stmt.close
        conn.close
        conn.close
        conn.closed?.should be_true
      end
    end

    it_on_capsicum "refuses a row that cannot fit the reply cap" do
      with_server(configure: ->(c : PSvc::Config) { c.max_reply_bytes = 1024; c.max_value_bytes = 700 }) do |_core, client, _tmp|
        client.rows("echo2", ["x" * 100]).size.should eq(1)
        expect_raises(PApi::TooLarge) { client.rows("echo2", ["x" * 600]) }
        expect_raises(PApi::TooLarge) { client.rows("echo2", [Bytes.new(600)]) }
        expect_raises(PApi::TooLarge) { client.rows("echo2", ["x" * 701]) }
        expect_raises(PApi::TooLarge) { client.rows("echo2", [Bytes.new(701)]) }
      end
    end
  end

  describe "hostile ad-hoc SQL" do
    it_on_capsicum "refuses statements that are empty, several, or never authorized" do
      with_server(configure: adhoc_config(tables: ["notes"], writable: ["notes"])) do |_core, client, _tmp|
        ["", "   ", ";", "-- just a comment", "/* x */"].each do |sql|
          bad_request(/empty/) { client.exec(sql) }
        end
        client.exec("SELECT count(*) FROM notes ;  \n\t ").rows.first.first.should eq(0_i64)
        client.exec("SELECT 1;;").rows.size.should eq(1)
        bad_request(/one statement/) { client.exec("SELECT 1; SELECT 2") }
        bad_request(/one statement/) { client.exec("SELECT 1; DELETE FROM notes") }
        bad_request(/one statement/) { client.exec("SELECT 1; -- x\nSELECT 2") }
        expect_raises(PApi::Denied) { client.exec("ATTACH DATABASE '/etc/passwd' AS p") }
        expect_raises(PApi::Denied) { client.exec("PRAGMA writable_schema = 1") }
        expect_raises(PApi::Denied) { client.exec("SELECT load_extension('/lib/x.so')") }
        expect_raises(PApi::Denied) { client.exec("VACUUM") }
        expect_raises(PApi::Denied) { client.exec("BEGIN") }
        expect_raises(PApi::Denied) { client.exec("COMMIT") }
        expect_raises(PApi::Denied) { client.exec("CREATE TABLE x (a)") }
        expect_raises(PApi::Denied) { client.exec("SELECT * FROM secrets") }
        expect_raises(PApi::Denied) { client.exec("SELECT sql FROM sqlite_master") }
        expect_raises(PApi::SqlError) { client.exec("UPDATE sqlite_master SET sql = ''") }
        expect_raises(PApi::SqlError) { client.exec("SELECT readfile('/etc/passwd')") }
        expect_raises(PApi::Denied) { client.exec("SELECT * FROM pragma_table_info('secrets')") }
        expect_raises(PApi::TooLarge) { client.exec("SELECT 1 /*" + "x" * 9000 + "*/") }
        expect_raises(PApi::SqlError) { client.exec("SELEKT 1") }
        # a NUL byte ends the string on the wire: what follows is dropped, never run
        client.exec("INSERT INTO notes (body) VALUES ('1'); \0 DELETE FROM notes").changes.should eq(1)
        client.exec("SELECT count(*) FROM notes").rows.first.first.should eq(1_i64)
        client.exec("INSERT INTO notes (body) VALUES (?1)", ["still works"]).changes.should eq(1)
      end
    end

    it_on_capsicum "refuses a write without a writable table and a read that writes" do
      with_server(configure: adhoc_config(tables: ["notes"])) do |_core, client, _tmp|
        expect_raises(PApi::Denied) { client.exec("INSERT INTO notes (body) VALUES ('x')") }
        expect_raises(PApi::Denied) { client.exec("DELETE FROM notes") }
        client.exec("SELECT 1").rows.size.should eq(1)
      end
    end

    it_on_capsicum "caps parameters and sql length at the edge" do
      with_server(configure: ->(c : PSvc::Config) {
        c.adhoc = PSvc::AdHoc.new(tables: ["notes"])
        c.max_params = 3
        c.max_sql_length = 100
      }) do |_core, client, _tmp|
        sql = "SELECT ?1, ?2, ?3"
        client.exec(sql, [1, 2, 3]).rows.first.should eq([1_i64, 2_i64, 3_i64])
        expect_raises(PApi::TooLarge) { client.exec(sql, [1, 2, 3, 4]) }
        expect_raises(PApi::TooLarge) { client.query("echo2", [1, 2, 3, 4]) { } }
        expect_raises(PApi::TooLarge) { client.api.open_cursor("echo2", PSvc::Params.positional([1, 2, 3, 4])) }
        exact = "SELECT 1" + " " * 92
        exact.bytesize.should eq(100)
        client.exec(exact).rows.size.should eq(1)
        expect_raises(PApi::TooLarge) { client.exec(exact + " ") }
        expect_raises(PApi::SqlError) { client.exec("SELECT ?1, ?2, ?3, ?4") }
        expect_raises(PApi::BadRequest) { client.exec(sql, [1, 2]) }
      end
    end

    it_on_capsicum "stops a statement that runs too long, in the session's transaction too" do
      with_server(configure: ->(c : PSvc::Config) { c.statement_timeout = 80.milliseconds }) do |_core, client, _tmp|
        client.execute("add", {"body" => "keep", "author" => "x"})
        expect_raises(PApi::TimedOut) { client.rows("bomb") }
        client.api.begin_tx("write")
        client.execute("add", {"body" => "in tx", "author" => "x"})
        # an interrupted write rolls the whole transaction back in SQLite
        expect_raises(PApi::TimedOut) { client.execute("loop_write") }
        expect_raises(PApi::TimedOut) { client.execute("add", {"body" => "x", "author" => "x"}) }
        client.api.rollback # the notice is gone, nothing open
        client.api.begin_tx("write")
        client.api.commit
        client.rows("all").map(&.string("body")).should eq(["keep"])

        # the same through a RETURNING write (a savepoint of its own that SQLite already dropped)
        client.api.begin_tx("write")
        expect_raises(PApi::TimedOut) { client.execute("loop_ret") }
        client.api.rollback

        # a rollback is all the client needs to say after the notice
        client.api.begin_tx("write")
        expect_raises(PApi::TimedOut) { client.execute("loop_write") }
        client.api.rollback
        client.api.rollback

        # the same for a commit after the notice
        client.api.begin_tx("write")
        expect_raises(PApi::TimedOut) { client.execute("loop_write") }
        expect_raises(PApi::TimedOut) { client.api.commit }
        client.scalar(Int64, "count").should eq(1)
      end
    end
  end

  describe "statements and parameters" do
    it_on_capsicum "refuses malformed parameter names and values" do
      with_server do |_core, client, _tmp|
        bad_request(/parameter name/) { client.execute("add", {"" => "x"}) }
        bad_request(/unknown parameter/) { client.execute("add", {"bo\0dy" => "x", "author" => "a"}) }
        bad_request(/unknown parameter/) { client.execute("add", {"body" => "x", "bogus" => "a"}) }
        client.execute("at", {"@b" => "x", "a" => "a"}).changes.should eq(1)
        expect_raises(ArgumentError) { PSvc::Params.new([1_i64.as(PSvc::Value)], ["a", "b"]) }
        expect_raises(ArgumentError, /unsupported/) { client.query("echo", [Time.utc]) { } }
        PSvc::Params.of(true, false, :sym, 3_u8, 1.5_f32, nil, Bytes[1]).values.should eq(
          [1_i64, 0_i64, "sym", 3_i64, 1.5_f64, nil, Bytes[1]] of PSvc::Value)
        PSvc::Client.params(nil).size.should eq(0)
        PSvc::Client.params("a").values.should eq(["a"] of PSvc::Value)
        PSvc::Client.params(Bytes[1]).size.should eq(1)
        PSvc::Client.params(1).values.should eq([1_i64] of PSvc::Value)
        PSvc::Client.params({a: 1}).names.should eq(["a"])
        PSvc::Client.params([1, 2]).size.should eq(2)
        ps = PSvc::Params.none
        PSvc::Client.params(ps).should be(ps)
      end
    end

    it_on_capsicum "refuses more values than one message may carry, and bad wire data" do
      with_server do |_core, client, _tmp|
        too_many = PSvc::Params.new(Array(PSvc::Value).new(PSvc::MAX_VALUES + 1) { 1_i64.as(PSvc::Value) })
        expect_raises(ArgumentError, /too many/) { client.api.run("echo", too_many) }

        b = FreeBSD::NVList::Builder.new
        b.binary("t", Bytes.new(PSvc::MAX_VALUES + 1))
        expect_raises(ArgumentError, /too many/) { PSvc::ValueCodec.get(FreeBSD::NVList::PullParser.new(b.to_unsafe)) }
        b = FreeBSD::NVList::Builder.new
        b.binary("t", Bytes[0, 77])
        expect_raises(ArgumentError, /unknown value tag 77/) { PSvc::ValueCodec.get(FreeBSD::NVList::PullParser.new(b.to_unsafe)) }
        b = FreeBSD::NVList::Builder.new
        b.binary("t", Bytes[0, 0])
        b.string_array("names", ["only one"])
        expect_raises(ArgumentError, /differ/) { PSvc::Params.new(FreeBSD::NVList::PullParser.new(b.to_unsafe)) }
        PSvc::ValueCodec.size_of(nil).should eq(32)
        PSvc::ValueCodec.size_of(Bytes.new(3)).should eq(43)
      end
    end

    it_on_capsicum "undoes a write whose RETURNING rows exceed the row cap" do
      with_server do |_core, client, _tmp|
        expect_raises(PApi::TooLarge) { client.execute("returning_many", ["x"]) }
        client.scalar(Int64, "count").should eq(0)
        client.api.begin_tx("write")
        expect_raises(PApi::TooLarge) { client.execute("returning_many", ["x"]) }
        client.api.commit
        client.scalar(Int64, "count").should eq(0)
      end
    end

    it_on_capsicum "wraps the Row accessors" do
      with_server do |_core, client, _tmp|
        client.execute("add", {"body" => "b", "author" => nil})
        row = client.rows("all").first
        row[0].should eq(1_i64)
        row[1].should eq("b")
        row["body"].should eq("b")
        row["nope"]?.should be_nil
        row["body"]?.should eq("b")
        row.string?("author").should be_nil
        row.int?("author").should be_nil
        row.to_h.keys.should eq(["id", "body", "author"])
        expect_raises(KeyError, /no column nope/) { row["nope"] }
        expect_raises(TypeCastError) { row.string("id") }
        types = client.rows("types").first
        types.float("i").should eq(42.0)
        client.scalar("count").should eq(1_i64)
        expect_raises(TypeCastError) { client.scalar(String, "count") }
        client.scalar("echo2", [1]).should eq(1_i64)
      end
    end
  end

  describe "cursors" do
    it_on_capsicum "validates cursor calls and works inside transactions" do
      with_server do |_core, client, _tmp|
        3.times { |i| client.execute("add", {"body" => "n#{i}", "author" => "x"}) }
        expect_raises(PApi::NotFound) { client.api.open_cursor("nope", PSvc::Params.none) }
        expect_raises(PApi::Denied) { client.api.open_cursor("evil_write", PSvc::Params.none) }
        client.scalar(Int64, "count").should eq(3)
        id = client.api.open_cursor("all", PSvc::Params.none)
        bad_request(/positive/) { client.api.fetch(id, 0) }
        bad_request(/positive/) { client.api.fetch(id, -5) }
        client.api.fetch(id, 100).more.should be_false
        client.api.close_cursor(id)
        client.api.close_cursor(id) # unknown: harmless
        client.api.close_cursor(424242)

        # cursors in a read transaction and in a write transaction, dropped by commit
        client.transaction(:read) do |tx|
          cid = tx.api.open_cursor("all", PSvc::Params.none)
          tx.api.fetch(cid, 1).rows.size.should eq(1)
          expect_raises(PApi::Denied) { tx.api.open_cursor("evil_write", PSvc::Params.none) }
        end
        client.transaction do |tx|
          cid = tx.api.open_cursor("all", PSvc::Params.none)
          tx.api.fetch(cid, 1).more.should be_true
          tx.each("all", page: 2) { }
        end
        expect_raises(PApi::NotFound) { client.api.fetch(1_i64, 1) }
      end
    end

    it_on_capsicum "keeps a pinned cursor open across another transaction" do
      with_server do |_core, client, _tmp|
        3.times { |i| client.execute("add", {"body" => "n#{i}", "author" => "x"}) }
        id = client.api.open_cursor("all", PSvc::Params.none)
        client.api.fetch(id, 1).rows.size.should eq(1) # the snapshot starts here
        client.transaction { |tx| tx.execute("add", {"body" => "tx", "author" => "x"}) }
        client.api.fetch(id, 10).rows.size.should eq(2)
      end
    end

    it_on_capsicum "drops a cursor whose statement runs too long" do
      with_server(configure: ->(c : PSvc::Config) { c.statement_timeout = 60.milliseconds }) do |_core, client, _tmp|
        id = client.api.open_cursor("bomb", PSvc::Params.none)
        expect_raises(PApi::TimedOut) { client.api.fetch(id, 1) }
        expect_raises(PApi::NotFound) { client.api.fetch(id, 1) }
      end
    end

    it_on_capsicum "returns the reader when opening a cursor fails" do
      with_server(configure: ->(c : PSvc::Config) { c.max_readers = 1 }) do |_core, client, _tmp|
        3.times do
          expect_raises(PApi::BadRequest) { client.api.open_cursor("by_author", PSvc::Params.none) }
          expect_raises(PApi::Denied) { client.api.open_cursor("evil_write", PSvc::Params.none) }
        end
        client.scalar(Int64, "count").should eq(0)
      end
    end
  end

  describe "transactions" do
    it_on_capsicum "refuses transactions when disabled and nested ones" do
      with_server(configure: ->(c : PSvc::Config) { c.allow_transactions = false }) do |_core, client, _tmp|
        expect_raises(PApi::Denied) { client.api.begin_tx("write") }
        expect_raises(PApi::Denied) { client.api.commit }
        client.api.rollback
      end
      with_server do |_core, client, _tmp|
        client.api.begin_tx("read")
        bad_request(/already open/) { client.api.begin_tx("write") }
        bad_request(/already open/) { client.api.begin_tx("read") }
        client.api.rollback
        client.api.rollback
        bad_request(/no transaction/) { client.api.commit }
      end
    end

    it_on_capsicum "reports a failed commit and leaves nothing open" do
      migrations = ["CREATE TABLE parent (id INTEGER PRIMARY KEY); CREATE TABLE child (p INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);"]
      stmts = ->(c : PSvc::Config) {
        c.statements["child"] = PSvc::Statement.write("INSERT INTO child (p) VALUES (?1)")
        c.statements["n"] = PSvc::Statement.read("SELECT count(*) FROM child")
      }
      with_server(migrations, stmts) do |_core, client, _tmp|
        client.api.begin_tx("write")
        client.execute("child", [99])
        ex = expect_raises(PApi::Constraint) { client.api.commit }
        ex.kind.should eq("foreign_key")
        client.scalar(Int64, "n").should eq(0)
        client.api.begin_tx("write") # the write lock was released
        client.api.rollback
      end
    end

    it_on_capsicum "does not let a stuck write lock hang a session" do
      with_server(configure: ->(c : PSvc::Config) { c.busy_timeout = 30.milliseconds }) do |core, client, tmp|
        # another connection (think: another process) holds SQLite's write lock
        other = PSvc::Connection.new(File.join(tmp, "app.db"), false, core.config, restricted: false)
        other.exec("BEGIN IMMEDIATE")
        begin
          expect_raises(PApi::Busy) { client.api.begin_tx("write") }
          expect_raises(PApi::Busy) { client.execute("add", {"body" => "x", "author" => "x"}) }
        ensure
          other.exec("ROLLBACK")
          other.close
        end
        client.api.begin_tx("write")
        client.api.commit
      end
    end

    it_on_capsicum "refuses a write that waited for the lock when the session ended meanwhile" do
      with_server(configure: ->(c : PSvc::Config) { c.busy_timeout = 2.seconds }) do |core, _client, _tmp|
        holder = PSvc::Server.new(core)
        waiter = PSvc::Server.new(core)
        holder.begin_tx("write")
        results = Channel(Exception?).new
        {-> { waiter.run("add", PSvc::Params.new(["x".as(PSvc::Value), nil], ["body", "author"])) },
         -> { waiter.begin_tx("write") }}.each do |call|
          spawn do
            call.call
            results.send(nil)
          rescue ex
            results.send(ex)
          end
          sleep 20.milliseconds
          waiter.end_session
          holder.rollback
          ex = results.receive
          ex.should be_a(PApi::BadRequest)
          holder.begin_tx("write")
          waiter = PSvc::Server.new(core)
        end
        holder.rollback
      end
    end

    it_on_capsicum "answers every call of an ended session with BadRequest" do
      with_server(configure: ->(c : PSvc::Config) {
        c.allow_checkpoint = true
        c.allow_optimize = true
        c.allow_integrity_check = true
        c.allow_user_version = true
        c.adhoc = PSvc::AdHoc.new
      }) do |core, client, _tmp|
        client.user_version.should be >= 0
        core.close
        bad_request(/session closed/) { client.scalar("count") }
        bad_request(/session closed/) { client.execute("add", {"body" => "x", "author" => "x"}) }
        bad_request(/session closed/) { client.exec("SELECT 1") }
        bad_request(/session closed/) { client.api.open_cursor("all", PSvc::Params.none) }
        bad_request(/session closed/) { client.api.begin_tx("write") }
        bad_request(/session closed/) { client.user_version }
        bad_request(/session closed/) { client.checkpoint }
        bad_request(/session closed/) { client.optimize }
        bad_request(/session closed/) { client.integrity_check }
      end
    end
  end

  describe "client helpers" do
    it_on_capsicum "runs ad-hoc queries and refuses a cut reply" do
      with_server(configure: adhoc_config(tables: ["notes"], writable: ["notes"], max_rows: 2)) do |_core, client, _tmp|
        3.times { |i| client.exec("INSERT INTO notes (body) VALUES (?1)", ["n#{i}"]) }
        seen = [] of String
        client.query_sql("SELECT body FROM notes WHERE id < ?1 ORDER BY id", [3]) { |row| seen << row.string("body") }
        seen.should eq(["n0", "n1"])
        expect_raises(PSvc::TruncatedError) { client.query_sql("SELECT body FROM notes") { } }
      end
    end

    it_on_capsicum "still raises the original error when the service is gone during cleanup" do
      with_server do |_core, client, _tmp|
        client.execute("add", {"body" => "x", "author" => "x"})
        expect_raises(Exception, "boom") do
          client.transaction do |tx|
            tx.close
            raise "boom"
          end
        end
      end
      with_server do |_core, client, _tmp|
        3.times { |i| client.execute("add", {"body" => "n#{i}", "author" => "x"}) }
        expect_raises(Exception) do
          client.each("all", page: 1) { client.close }
        end
      end
    end
  end

  describe "maintenance" do
    it_on_capsicum "refuses disabled commands and ones that clash with a transaction" do
      with_server do |_core, client, _tmp|
        expect_raises(PApi::Denied) { client.user_version }
        expect_raises(PApi::Denied) { client.checkpoint }
        expect_raises(PApi::Denied) { client.optimize }
        expect_raises(PApi::Denied) { client.integrity_check }
        expect_raises(PApi::Denied) { client.exec("SELECT 1") }
      end
      with_server(configure: ->(c : PSvc::Config) { c.allow_checkpoint = true; c.allow_optimize = true }) do |_core, client, _tmp|
        client.api.begin_tx("write")
        bad_request(/write transaction/) { client.checkpoint }
        bad_request(/inside a transaction/) { client.optimize }
        client.api.rollback
        client.api.begin_tx("read")
        bad_request(/inside a transaction/) { client.optimize }
        client.checkpoint(:passive).busy.should be_false
        client.api.rollback
        bad_request(/unknown checkpoint/) { client.api.checkpoint("PASSIVE") }
      end
    end
  end
end
