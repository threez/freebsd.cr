# ameba:disable Lint/SpecFilename
require "../spec_helper"
require "file_utils"
require "../../src/freebsd/services/sqlite"

# Shared by the SQLite service specs (in-process and capability mode).
module SqliteSpecSupport
  alias Svc = FreeBSD::Services::Sqlite

  MIGRATIONS = [
    "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, author TEXT);" \
    "CREATE TABLE uniq (k TEXT UNIQUE);" \
    "CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB);" \
    "CREATE TABLE secrets (id INTEGER PRIMARY KEY, token TEXT);" \
    "INSERT INTO secrets (token) VALUES ('s3cr3t');",
    "CREATE INDEX notes_author ON notes (author);",
  ]

  def self.statements : Hash(String, Svc::Statement)
    {
      "add"        => Svc::Statement.write("INSERT INTO notes (body, author) VALUES (:body, :author)"),
      "all"        => Svc::Statement.read("SELECT id, body, author FROM notes ORDER BY id", max_rows: 100),
      "by_author"  => Svc::Statement.read("SELECT id, body FROM notes WHERE author = ?1 ORDER BY id"),
      "count"      => Svc::Statement.read("SELECT count(*) AS n FROM notes"),
      "types"      => Svc::Statement.read("SELECT NULL AS n, 42 AS i, 1.5 AS r, 'txt' AS t, x'0102' AS b, '' AS e, zeroblob(0) AS z"),
      "uniq_add"   => Svc::Statement.write("INSERT INTO uniq (k) VALUES (?1)"),
      "blob_add"   => Svc::Statement.write("INSERT INTO blobs (data) VALUES (?1)"),
      "blobs"      => Svc::Statement.read("SELECT id, data FROM blobs ORDER BY id", max_rows: 10_000),
      "evil_write" => Svc::Statement.read("DELETE FROM notes"),
      "bomb"       => Svc::Statement.read("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c"),
      "series"     => Svc::Statement.read("WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c LIMIT 5000) SELECT x FROM c", max_rows: 100),
      "echo"       => Svc::Statement.read("SELECT ?1 AS v"),
    }
  end

  # The in-process server, its temp directory and the clients made for it.
  class Env
    getter server : Svc::Server
    getter dir : FreeBSD::Capsicum::Directory
    getter tmp : String
    @clients = [] of Svc::Client
    @edges = [] of FreeBSD::Privsep::Edge

    def initialize(@tmp : String, & : Svc::Config ->)
      @dir = FreeBSD::Capsicum.register_sqlite_dir(@tmp)
      config = Svc::Config.new(@dir, "app.db")
      config.statements = SqliteSpecSupport.statements
      yield config
      @core = Svc::Core.new(config)
      @core.apply_migrations(MIGRATIONS)
      # not served to anyone: a handle for `apply_migrations` and `core`
      @server = Svc::Server.new(@core)
    end

    # A client on a new session (its own edge).
    def client : Svc::Client
      client, edge = SqliteSpecSupport.connect(Svc::Server.new(@core))
      @clients << client
      @edges << edge
      client
    end

    def close : Nil
      @clients.each { |c| c.close rescue nil }
      @core.close
      FreeBSD::Capsicum.unregister_directory(@dir)
      @dir.close
    end
  end

  def self.connect(server : Svc::Server) : {Svc::Client, FreeBSD::Privsep::Edge}
    a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
    # hostile-client specs make hundreds of denied calls on purpose
    limits = FreeBSD::Privsep::Limits.new(error_budget: 1_000_000, error_rate: 100_000)
    edge = FreeBSD::Privsep::Edge.new(b, peer: "app", local: "db", limits: limits, dispatcher: server).start
    {Svc::Client.connect(a, peer: "db", local: "app", limits: limits), edge}
  end

  def self.with_env(configure : Svc::Config -> = ->(_config : Svc::Config) { }, & : Env, Svc::Client ->) : Nil
    tmp = File.tempname("sqlite_svc", "")
    Dir.mkdir(tmp)
    env = Env.new(tmp) { |config| configure.call(config) }
    begin
      yield env, env.client
    ensure
      env.close
      FileUtils.rm_rf(tmp) rescue nil
    end
  end

  # Runs the service in a pdfork'd child that has entered capability mode,
  # serving over a socket pair; yields the client and the child's process
  # descriptor to the parent. Returns the child's exit status (nil when the
  # block killed it). The child exits 0 when the parent hangs up.
  def self.in_sandbox(config : Svc::Config, migrations : Array(String)? = MIGRATIONS, extra : Int32 = 0,
                      & : Svc::Client, FreeBSD::Capsicum::ProcessDescriptor, Array(Svc::Client) ->) : Process::Status?
    pairs = Array.new(1 + extra) { UNIXSocket.pair(Socket::Type::SEQPACKET) }
    # hostile-client specs make hundreds of denied calls on purpose
    limits = FreeBSD::Privsep::Limits.new(error_budget: 1_000_000, error_rate: 100_000)
    pd = FreeBSD::Capsicum.pdfork do
      pairs.each(&.first.close)
      FreeBSD::Capsicum.sandbox!
      core = Svc::Core.new(config)
      core.apply_migrations(migrations) if migrations
      open_edges = pairs.size
      closed = Channel(Nil).new
      pairs.each do |pair|
        edge = FreeBSD::Privsep::Edge.new(pair.last, peer: "app", local: "db", limits: limits,
          dispatcher: Svc::Server.new(core))
        edge.on_close do
          open_edges -= 1
          closed.close if open_edges == 0
        end
        edge.start
      end
      begin
        closed.receive
      rescue Channel::ClosedError
      end
      core.close
      0
    end
    pairs.each(&.last.close)
    clients = pairs.map { |pair| Svc::Client.connect(pair.first, peer: "db", local: "app", limits: limits) }
    begin
      yield clients.first, pd, clients[1..]
    ensure
      clients.each { |c| c.close rescue nil }
    end
    status = pd.wait(10.seconds)
    unless status
      pd.kill(Signal::KILL)
      status = pd.wait
    end
    pd.close
    status
  end

  def self.with_dir(& : String, FreeBSD::Capsicum::Directory ->) : Nil
    tmp = File.tempname("sqlite_svc", "")
    Dir.mkdir(tmp)
    dir = FreeBSD::Capsicum.register_sqlite_dir(tmp)
    begin
      yield tmp, dir
    ensure
      FreeBSD::Capsicum.unregister_directory(dir)
      dir.close
      FileUtils.rm_rf(tmp) rescue nil
    end
  end

  def self.config_for(dir : FreeBSD::Capsicum::Directory) : Svc::Config
    config = Svc::Config.new(dir, "app.db")
    config.statements = statements
    config
  end
end
