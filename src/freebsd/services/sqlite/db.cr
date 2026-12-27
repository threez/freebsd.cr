require "db"
require "uri"
require "http/params"
require "../sqlite"

module FreeBSD::Services::Sqlite
  # A [crystal-db](https://github.com/crystal-lang/crystal-db) driver that talks
  # to the SQLite service instead of linking SQLite: `DB.open` gives the usual
  # `query`, `exec`, `scalar`, `transaction` and pooling, and SQLite itself runs
  # only in the confined service process.
  #
  # ```
  # require "freebsd/services/sqlite/db" # needs the `db` shard
  #
  # # how to reach the service: one new socket per pooled connection
  # FreeBSD::Services::Sqlite::Driver.register("notes") { UNIXSocket.new("/var/run/notes.sock", Socket::Type::SEQPACKET) }
  #
  # DB.open("freebsd-sqlite://notes?max_pool_size=4") do |db|
  #   db.exec "INSERT INTO notes (body) VALUES (?)", "hello"
  #   db.query_each("SELECT id, body FROM notes") { |rs| puts rs.read(Int64, String) }
  #   db.transaction { |tx| tx.connection.exec "DELETE FROM notes" }
  # end
  # ```
  #
  # The URI is `freebsd-sqlite://<name>[?mode=sql|named][&peer=db][&local=app]`,
  # `<name>` being a connector registered with `Driver.register`. `peer` and
  # `local` are the edge names both sides agree on (default: `db` and the
  # process name). Every pooled connection is
  # one session (one edge) of the service, so set `max_pool_size` to what the
  # service accepts.
  #
  # * `mode=sql` (default): the query text is ad-hoc SQL, which the service
  #   runs only when it enables `config.adhoc`, behind its authorizer (no
  #   `PRAGMA`, `ATTACH`, ... ).
  # * `mode=named`: the query text is the **name** of a statement the service
  #   was configured with (`db.query_each("by_author", "ann")`; `db.exec("add",
  #   "hello", "ann")`). Queries use a cursor, so large results stream.
  #
  # Arguments bind positionally (`?1`, `?2`, ...); `Time` is stored as text like
  # crystal-sqlite3 does. Transactions use the service's own transaction calls
  # (`BEGIN`/`COMMIT` are not ad-hoc SQL); savepoints (nested transactions) are
  # not supported. A reply cut at the service's cap raises `DB::Error` in
  # `sql` mode; use `named` mode for results that may be large.
  class Driver < ::DB::Driver
    DATE_FORMAT_SUBSECOND = "%F %H:%M:%S.%L"
    DATE_FORMAT_SECOND    = "%F %H:%M:%S"

    alias Connector = -> UNIXSocket

    @@connectors = {} of String => Connector
    @@mutex = Mutex.new

    # Make `name` (the host of the URI) reach a service: the block returns a
    # new connected `SOCK_SEQPACKET` socket, once per pooled connection.
    def self.register(name : String, &connector : -> UNIXSocket) : Nil
      @@mutex.synchronize { @@connectors[name] = connector }
    end

    def self.unregister(name : String) : Nil
      @@mutex.synchronize { @@connectors.delete(name) }
    end

    # :nodoc:
    def self.connector(name : String) : Connector
      @@mutex.synchronize { @@connectors[name]? } || raise ::DB::Error.new("no SQLite service connector registered as #{name.inspect}")
    end

    enum Mode
      Sql
      Named
    end

    class ConnectionBuilder < ::DB::ConnectionBuilder
      def initialize(@options : ::DB::Connection::Options, @name : String, @mode : Mode, @peer : String, @local : String)
      end

      def build : ::DB::Connection
        Connection.new(@options, Driver.connector(@name), @mode, @peer, @local)
      end
    end

    def connection_builder(uri : URI) : ::DB::ConnectionBuilder
      name = uri.hostname || raise ::DB::Error.new("freebsd-sqlite URI needs a connector name (freebsd-sqlite://name)")
      params = HTTP::Params.parse(uri.query || "")
      mode = case params.fetch("mode", "sql")
             when "sql"   then Mode::Sql
             when "named" then Mode::Named
             else
               raise ::DB::Error.new("freebsd-sqlite: mode must be sql or named")
             end
      ConnectionBuilder.new(connection_options(params), name, mode,
        params.fetch("peer", "db"), params.fetch("local") { ::FreeBSD::Privsep.process_name })
    end

    # :nodoc:
    def self.params(args : Enumerable) : Params
      values = [] of Value
      args.each do |arg|
        values << case arg
        when Time then arg.in(Time::Location::UTC).to_s(DATE_FORMAT_SUBSECOND)
        else           Params.coerce(arg)
        end
      end
      Params.new(values)
    end

    class Connection < ::DB::Connection
      getter client : Client
      getter mode : Mode

      def initialize(options : ::DB::Connection::Options, connector : Connector, @mode : Mode, peer : String, local : String)
        super(options)
        @client = Connection.open_client(connector, peer, local)
      end

      protected def self.open_client(connector : Connector, peer : String, local : String) : Client
        Client.connect(connector.call, peer: peer, local: local)
      rescue ex
        raise ::DB::ConnectionRefused.new(cause: ex)
      end

      def named? : Bool
        @mode.named?
      end

      # The registered name (abstract in crystal-db since 0.15).
      def driver_name : String
        "freebsd-sqlite"
      end

      def build_prepared_statement(query) : ::DB::Statement
        Statement.new(self, query)
      end

      def build_unprepared_statement(query) : ::DB::Statement
        Statement.new(self, query)
      end

      # Runs the block; a gone peer is a lost connection (the pool replaces it).
      def guard(& : -> T) : T forall T
        yield
      rescue ex : ::FreeBSD::Privsep::PeerGoneError | ::FreeBSD::Privsep::TimeoutError
        raise ::DB::ConnectionLost.new(self, cause: ex)
      end

      def perform_begin_transaction
        guard { @client.api.begin_tx("write") }
      end

      def perform_commit_transaction
        guard { @client.api.commit }
      end

      def perform_rollback_transaction
        guard { @client.api.rollback }
      end

      def perform_create_savepoint(name)
        raise ::DB::Error.new("the SQLite service does not support savepoints")
      end

      def perform_release_savepoint(name)
        raise ::DB::Error.new("the SQLite service does not support savepoints")
      end

      def perform_rollback_savepoint(name)
        raise ::DB::Error.new("the SQLite service does not support savepoints")
      end

      protected def do_close
        super
        @client.close rescue nil
      end
    end

    class Statement < ::DB::Statement
      protected def perform_query(args : Enumerable) : ::DB::ResultSet
        conn = connection.as(Connection)
        params = Driver.params(args)
        conn.guard do
          if conn.named?
            api = conn.client.api
            id = api.open_cursor(command, params)
            begin
              ResultSet.new(self, api.fetch(id, ResultSet::PAGE), api, id)
            rescue ex
              (api.close_cursor(id) rescue nil)
              raise ex
            end
          else
            result = conn.client.exec(command, params)
            raise ::DB::Error.new("result exceeds the SQLite service's reply cap; use mode=named for large results") if result.more
            ResultSet.new(self, result)
          end
        end
      end

      protected def perform_exec(args : Enumerable) : ::DB::ExecResult
        conn = connection.as(Connection)
        params = Driver.params(args)
        result = conn.guard do
          conn.named? ? conn.client.api.run(command, params) : conn.client.exec(command, params)
        end
        ::DB::ExecResult.new(result.changes, result.last_insert_rowid)
      end
    end

    class ResultSet < ::DB::ResultSet
      PAGE = 100

      @columns : Array(String)
      @rows : Array(Array(Value))
      @more : Bool
      @row = -1
      @current : Array(Value) = [] of Value
      @column = 0

      def initialize(statement : Statement, first : Result, @api : Api::Client? = nil, @cursor : Int64 = 0_i64)
        super(statement)
        @columns = first.columns
        @rows = first.rows
        @more = @api ? first.more : false
      end

      def move_next : Bool
        @column = 0
        while (@row += 1) >= @rows.size
          return false unless @more && (api = @api)
          page = statement.connection.as(Connection).guard { api.fetch(@cursor, PAGE) }
          @rows = page.rows
          @more = page.more
          @row = -1
        end
        @current = @rows[@row]
        true
      end

      def column_count : Int32
        @columns.size
      end

      def column_name(index : Int32) : String
        @columns[index]
      end

      def next_column_index : Int32
        @column
      end

      def read
        value = @current[@column]
        @column += 1
        value
      end

      def read(t : UInt8.class) : UInt8
        read(Int64).to_u8
      end

      def read(t : UInt8?.class) : UInt8?
        read(Int64?).try &.to_u8
      end

      def read(t : UInt16.class) : UInt16
        read(Int64).to_u16
      end

      def read(t : UInt16?.class) : UInt16?
        read(Int64?).try &.to_u16
      end

      def read(t : UInt32.class) : UInt32
        read(Int64).to_u32
      end

      def read(t : UInt32?.class) : UInt32?
        read(Int64?).try &.to_u32
      end

      def read(t : Int8.class) : Int8
        read(Int64).to_i8
      end

      def read(t : Int8?.class) : Int8?
        read(Int64?).try &.to_i8
      end

      def read(t : Int16.class) : Int16
        read(Int64).to_i16
      end

      def read(t : Int16?.class) : Int16?
        read(Int64?).try &.to_i16
      end

      def read(t : Int32.class) : Int32
        read(Int64).to_i32
      end

      def read(t : Int32?.class) : Int32?
        read(Int64?).try &.to_i32
      end

      def read(t : Float32.class) : Float32
        read(Float64).to_f32
      end

      def read(t : Float32?.class) : Float32?
        read(Float64?).try &.to_f32
      end

      def read(t : Bool.class) : Bool
        read(Int64) != 0
      end

      def read(t : Bool?.class) : Bool?
        read(Int64?).try &.!=(0)
      end

      def read(t : Time.class) : Time
        parse_time(read(String))
      end

      def read(t : Time?.class) : Time?
        read(String?).try { |text| parse_time(text) }
      end

      private def parse_time(text : String) : Time
        format = text.includes?('.') ? DATE_FORMAT_SUBSECOND : DATE_FORMAT_SECOND
        Time.parse(text, format, location: Time::Location::UTC)
      end

      protected def do_close
        if (api = @api) && @more
          (api.close_cursor(@cursor) rescue nil)
        end
        super
      end
    end
  end
end

DB.register_driver "freebsd-sqlite", FreeBSD::Services::Sqlite::Driver
