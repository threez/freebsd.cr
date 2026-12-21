# Fixture for spec/services/sqlite_launch_spec.cr: the SQLite service started
# by Sandbox.define, with two clients (main and `other`) of the one `db`
# process. Every client edge gets its own session (per-edge handler factory).
#
#   main --talks_to--> db (sqlite directive, capability mode, serves Sqlite::Api)
#   main --talks_to--> other --talks_to--> db
#
#   DB_DIR - directory for the database (empty, made by the spec)
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/services/sqlite"

private alias Svc = FreeBSD::Services::Sqlite

FreeBSD::Privsep.service SqliteFixtureOther do
  rpc count, returns: Int64
  rpc stray_commit, returns: String
  rpc add(body : String), returns: Int64
end

# The database, opened when the first edge is built (after cap_enter, with the
# directory descriptor of the `sqlite` directive) and migrated once.
SQLITE_FIXTURE_SERVICE = Svc::Service.new(migrations: [
  "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL)",
]) do
  config = Svc::Config.new(FreeBSD::Sandbox::Processes::Db.dir, "app.db")
  config.statements = {
    "add"   => Svc::Statement.write("INSERT INTO notes (body) VALUES (?1)"),
    "count" => Svc::Statement.read("SELECT count(*) FROM notes"),
  }
  config
end

class SqliteFixtureOtherHandler < SqliteFixtureOther::Handler
  private def db : Svc::Client
    Svc::Client.new(FreeBSD::Sandbox.db)
  end

  def count : Int64
    db.scalar(Int64, "count")
  end

  def add(body : String) : Int64
    db.execute("add", [body]).last_insert_rowid
  end

  # `commit` with no transaction of its own: must not touch main's.
  def stray_commit : String
    FreeBSD::Sandbox.db.commit
    "committed"
  rescue ex : Svc::Api::BadRequest
    "bad_request: #{ex.reason}"
  end
end

FreeBSD::Sandbox.define do
  talks_to :db, :other

  process :db do
    sqlite "dir", ENV["DB_DIR"]
    serves Svc::Api, with: ->(edge : FreeBSD::Privsep::Edge) { SQLITE_FIXTURE_SERVICE.handler(edge) }
  end

  process :other do
    talks_to :db
    serves SqliteFixtureOther, with: SqliteFixtureOtherHandler
  end
end

Svc::Api::Client
SqliteFixtureOther::Client
main = Svc::Client.new(FreeBSD::Sandbox.db)
other = FreeBSD::Sandbox.other

puts "main add: #{main.execute("add", ["one"]).last_insert_rowid}"
puts "other add: #{other.add("two")}"
puts "main count: #{main.scalar(Int64, "count")}"

# main holds a write transaction; `other` is a different session: it does not
# share it (reads the committed state, is not "in" the transaction)
main.api.begin_tx("write")
main.execute("add", ["three"])
puts "other during main tx: #{other.count}"
puts "other stray commit: #{other.stray_commit}"
main.api.commit
puts "other after commit: #{other.count}"

# a transaction rolled back through the session of main only
main.api.begin_tx("write")
main.execute("add", ["gone"])
main.api.rollback
puts "main final: #{main.scalar(Int64, "count")}"
