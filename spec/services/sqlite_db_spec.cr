require "./sqlite_support"
require "../../src/freebsd/services/sqlite/db"

private alias Svc = FreeBSD::Services::Sqlite

# The crystal-db driver over an in-process service (sessions share one Core).
private def with_driver(adhoc : Bool = true, mode : String = "sql", max_rows : Int32 = 1000, & : DB::Database, SqliteSpecSupport::Env ->) : Nil
  config_block = ->(config : Svc::Config) {
    config.adhoc = Svc::AdHoc.new(tables: ["notes", "blobs"], writable: ["notes", "blobs"], max_rows: max_rows) if adhoc
  }
  SqliteSpecSupport.with_env(config_block) do |env, _client|
    name = "spec#{Random::Secure.hex(4)}"
    limits = FreeBSD::Privsep::Limits.new(error_budget: 1_000_000, error_rate: 100_000)
    edges = [] of FreeBSD::Privsep::Edge
    Svc::Driver.register(name) do
      a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
      edges << FreeBSD::Privsep::Edge.new(b, peer: "app", local: "db", limits: limits, dispatcher: Svc::Server.new(env.server.core)).start
      a
    end
    begin
      DB.open("freebsd-sqlite://#{name}?mode=#{mode}&local=app&max_pool_size=2") do |db|
        yield db, env
      end
    ensure
      Svc::Driver.unregister(name)
      edges.each { |e| e.close rescue nil }
    end
  end
end

describe Svc::Driver do
  it "names the driver (required by crystal-db 0.15)" do
    with_driver do |db, _env|
      db.using_connection { |conn| conn.as(Svc::Driver::Connection).driver_name.should eq "freebsd-sqlite" }
    end
  end

  it "inserts and reads rows with typed columns (sql mode)" do
    with_driver do |db, _env|
      result = db.exec("INSERT INTO notes (body, author) VALUES (?, ?)", "hello", "ann")
      result.rows_affected.should eq 1
      result.last_insert_id.should eq 1
      db.query_one("SELECT id, body, author FROM notes", as: {Int32, String, String}).should eq({1, "hello", "ann"})
      db.scalar("SELECT count(*) FROM notes").should eq 1
      db.query_all("SELECT body FROM notes WHERE author = ?", "nobody", as: String).should be_empty
    end
  end

  it "round-trips Bytes, NULL, Bool, Float and Time" do
    with_driver do |db, _env|
      time = Time.utc(2026, 1, 2, 3, 4, 5, nanosecond: 123_000_000)
      db.exec("INSERT INTO blobs (data) VALUES (?)", Bytes[1, 2, 3])
      db.query_one("SELECT data FROM blobs", as: Bytes).should eq Bytes[1, 2, 3]
      db.query_one("SELECT ?, ?, ?", nil, true, 1.5, as: {Int64?, Bool, Float64}).should eq({nil, true, 1.5})
      db.query_one("SELECT ?", time, as: Time).should eq time
    end
  end

  it "commits and rolls back transactions" do
    with_driver do |db, _env|
      db.transaction { |tx| tx.connection.exec("INSERT INTO notes (body) VALUES (?)", "kept") }
      db.transaction do |tx|
        tx.connection.exec("INSERT INTO notes (body) VALUES (?)", "gone")
        tx.rollback
      end
      db.query_all("SELECT body FROM notes", as: String).should eq ["kept"]
    end
  end

  it "refuses savepoints and statements the authorizer denies" do
    with_driver do |db, _env|
      expect_raises(DB::Error, /savepoints/) do
        db.transaction { |tx| tx.transaction { } }
      end
      expect_raises(Svc::Api::Denied) { db.exec("DELETE FROM secrets") }
      expect_raises(Svc::Api::Denied) { db.exec("PRAGMA user_version = 5") }
    end
  end

  it "maps constraint errors from the service" do
    with_driver do |db, _env|
      expect_raises(Svc::Api::Constraint) { db.exec("INSERT INTO notes (body) VALUES (NULL)") }
    end
  end

  it "runs named statements and streams cursors (named mode)" do
    with_driver(adhoc: false, mode: "named") do |db, _env|
      db.exec("add", "hello", "ann").rows_affected.should eq 1
      db.query_one("by_author", "ann", as: {Int64, String}).should eq({1_i64, "hello"})
      db.scalar("count").should eq 1
      expect_raises(Svc::Api::NotFound) { db.exec("nope") }
    end
  end

  it "streams a result larger than one page" do
    with_driver(adhoc: false, mode: "named") do |db, _env|
      count = 0
      db.query_each("series") { |rs| rs.read(Int64); count += 1 }
      count.should eq 5000
    end
  end

  it "stops a result over the reply cap in sql mode" do
    with_driver(max_rows: 10) do |db, _env|
      db.transaction do |tx|
        20.times { |i| tx.connection.exec("INSERT INTO notes (body) VALUES (?)", "n#{i}") }
      end
      expect_raises(DB::Error, /reply cap/) { db.query_all("SELECT id FROM notes", as: Int64) }
    end
  end

  it "rejects an unknown connector" do
    expect_raises(DB::Error, /no SQLite service connector/) { DB.open("freebsd-sqlite://nothere") }
  end
end
