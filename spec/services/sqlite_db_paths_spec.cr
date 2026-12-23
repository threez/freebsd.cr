require "./sqlite_support"
require "../../src/freebsd/services/sqlite/db"

private alias DSvc = FreeBSD::Services::Sqlite

# The crystal-db driver over an in-process service. `refuse` makes the
# connector fail (a service that is gone); `edges` are the service sides.
private def with_driver_paths(mode : String = "sql", configure : DSvc::Config -> = ->(_c : DSvc::Config) { },
                              & : DB::Database, Array(FreeBSD::Privsep::Edge), Hash(Symbol, Bool) ->) : Nil
  SqliteSpecSupport.with_env(->(config : DSvc::Config) {
    config.adhoc = DSvc::AdHoc.new(tables: ["notes", "blobs"], writable: ["notes", "blobs"], max_rows: 1000)
    configure.call(config)
  }) do |env, _client|
    name = "paths#{Random::Secure.hex(4)}"
    limits = FreeBSD::Privsep::Limits.new(error_budget: 1_000_000, error_rate: 100_000)
    edges = [] of FreeBSD::Privsep::Edge
    flags = {:refuse => false}
    DSvc::Driver.register(name) do
      raise "service is gone" if flags[:refuse]
      a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
      edges << FreeBSD::Privsep::Edge.new(b, peer: "app", local: "db", limits: limits, dispatcher: DSvc::Server.new(env.server.core)).start
      a
    end
    begin
      DB.open("freebsd-sqlite://#{name}?mode=#{mode}&local=app&max_pool_size=1&retry_attempts=1") do |db|
        yield db, edges, flags
      end
    ensure
      DSvc::Driver.unregister(name)
      edges.each { |e| e.close rescue nil }
    end
  end
end

describe DSvc::Driver do
  it "refuses a URI without a connector name or with an unknown mode" do
    expect_raises(DB::Error, /needs a connector name/) { DB.open("freebsd-sqlite:nothost") }
    expect_raises(DB::Error, /mode must be sql or named/) { DB.open("freebsd-sqlite://x?mode=raw") }
  end

  it_on_capsicum "reads every column type the driver converts" do
    with_driver_paths do |db, _edges, _flags|
      db.query_one("SELECT 200, 60000, 4000000000, -100, -30000, -2000000000", as: {UInt8, UInt16, UInt32, Int8, Int16, Int32}).should eq({200_u8, 60000_u16, 4_000_000_000_u32, -100_i8, -30000_i16, -2_000_000_000})
      db.query_one("SELECT 200, 60000, 4000000000, -100, -30000, -2000000000", as: {UInt8?, UInt16?, UInt32?, Int8?, Int16?, Int32?}).should eq({200_u8, 60000_u16, 4_000_000_000_u32, -100_i8, -30000_i16, -2_000_000_000})
      db.query_one("SELECT NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL", as: {UInt8?, UInt16?, UInt32?, Int8?, Int16?, Int32?, Float32?, Bool?, Time?, String?}).should eq({nil, nil, nil, nil, nil, nil, nil, nil, nil, nil})
      db.query_one("SELECT 1.25, 1.5, 1, 0, '2026-01-02 03:04:05', '2026-01-02 03:04:05', '2026-01-02 03:04:05.250'", as: {Float32, Float32?, Bool, Bool?, Time, Time?, Time}).should eq(
        {1.25_f32, 1.5_f32, true, false, Time.utc(2026, 1, 2, 3, 4, 5), Time.utc(2026, 1, 2, 3, 4, 5), Time.utc(2026, 1, 2, 3, 4, 5, nanosecond: 250_000_000)})
      db.query("SELECT 7 AS a, 'x' AS b") do |rs|
        rs.column_count.should eq(2)
        rs.column_name(1).should eq("b")
        rs.move_next.should be_true
        rs.next_column_index.should eq(0)
        rs.read.should eq(7_i64)
        rs.next_column_index.should eq(1)
        rs.read(String).should eq("x")
        rs.move_next.should be_false
      end
    end
  end

  it_on_capsicum "works unprepared and as a one-shot statement" do
    with_driver_paths do |db, _edges, _flags|
      db.unprepared.exec("INSERT INTO notes (body) VALUES (?)", "u").rows_affected.should eq(1)
      db.unprepared.query_one("SELECT body FROM notes", as: String).should eq("u")
      db.exec("INSERT INTO notes (body) VALUES (?)", "p")
      db.query_all("SELECT body FROM notes ORDER BY id", as: String).should eq(["u", "p"])
    end
  end

  it_on_capsicum "closes a cursor that still has rows when the result set is closed early" do
    with_driver_paths("named") do |db, _edges, _flags|
      db.query("series") do |rs|
        rs.move_next.should be_true
        rs.read(Int64).should eq(1)
      end # `series` has 5000 rows: the cursor is closed by the result set
      db.scalar("count").should eq(0)
      # a named statement that is not there
      expect_raises(DSvc::Api::NotFound) { db.query("nope") { } }
    end
  end

  it_on_capsicum "closes the cursor when the first page cannot be read" do
    with_driver_paths("named", ->(c : DSvc::Config) { c.statement_timeout = 50.milliseconds }) do |db, _edges, _flags|
      expect_raises(DSvc::Api::TimedOut) { db.query("bomb") { } }
      db.scalar("count").should eq(0)
    end
  end

  it_on_capsicum "treats a gone service as a lost connection, and a refusing connector as refused" do
    with_driver_paths do |db, edges, flags|
      db.scalar("SELECT 1").should eq(1)
      flags[:refuse] = true
      edges.each(&.close)
      expect_raises(DB::Error) { db.scalar("SELECT 1") }
      expect_raises(DB::Error) { db.exec("DELETE FROM notes") }
      expect_raises(DB::Error) { db.transaction { |tx| tx.connection.exec("DELETE FROM notes") } }
      flags[:refuse] = false
      db.scalar("SELECT 2").should eq(2) # a new connection is made
    end
  end

  it_on_capsicum "loses the stream of a cursor when the service goes away mid-result" do
    with_driver_paths("named") do |db, edges, _flags|
      expect_raises(DB::Error) do
        db.query("series") do |rs|
          rs.move_next
          edges.each(&.close)
          sleep 20.milliseconds
          200.times { rs.move_next }
        end
      end
    end
  end

  it_on_capsicum "does not fail a transaction block when the service went away inside it" do
    with_driver_paths do |db, edges, _flags|
      expect_raises(DB::Error) do
        db.transaction do |tx|
          edges.each(&.close)
          sleep 20.milliseconds
          tx.connection.exec("DELETE FROM notes")
        end
      end
    end
  end
end
