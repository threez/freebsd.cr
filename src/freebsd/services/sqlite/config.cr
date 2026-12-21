require "../../capsicum/directory"

module FreeBSD::Services::Sqlite
  # Base class of the errors raised on the launcher side (configuration,
  # migrations). Clients never see these; they get the declared `Api` errors.
  class Error < Exception
  end

  class ConfigError < Error
  end

  class MigrationError < Error
  end

  # One named statement. `write` statements run on the single writer
  # connection and may change data; every other statement runs on a read-only
  # connection. `max_rows` caps the rows of one reply (`run`) or one `fetch`.
  class Statement
    getter sql : String
    getter? write : Bool
    getter max_rows : Int32

    def initialize(@sql : String, *, @write : Bool = false, @max_rows : Int32 = 1000)
      raise ConfigError.new("max_rows must be positive") if @max_rows < 1
    end

    def self.read(sql : String, max_rows : Int32 = 1000) : Statement
      new(sql, max_rows: max_rows)
    end

    def self.write(sql : String, max_rows : Int32 = 1000) : Statement
      new(sql, write: true, max_rows: max_rows)
    end
  end

  # Ad-hoc SQL (`exec`) policy: what the authorizer lets through. Nothing is
  # allowed by default; `ATTACH`, `DETACH`, `PRAGMA`, virtual tables,
  # transaction control and `VACUUM` are never allowed.
  class AdHoc
    # Readable tables (lower case) and, per table, the readable columns or
    # `nil` for all of them.
    getter tables : Hash(String, Array(String)?)
    # Tables `INSERT`/`UPDATE`/`DELETE` may change. Empty: read-only.
    getter writable : Set(String)
    # `CREATE`/`DROP`/`ALTER`/`REINDEX`/`ANALYZE`.
    getter? ddl : Bool
    # SQL functions that may be called (lower case).
    getter functions : Set(String)
    getter max_rows : Int32

    DEFAULT_FUNCTIONS = %w[
      abs avg changes char coalesce concat concat_ws count date datetime dense_rank
      first_value format glob group_concat hex if ifnull iif instr json json_array
      json_extract json_object json_type json_valid julianday lag last_insert_rowid
      last_value lead length like likelihood likely lower ltrim max min nth_value
      nullif ntile octet_length percent_rank printf quote rank replace round row_number
      rtrim sign sqlite_version string_agg strftime substr substring sum time timediff
      total trim typeof unhex unicode unixepoch unlikely upper
    ]

    def initialize(tables : Hash(String, Array(String)?) | Array(String) = {} of String => Array(String)?,
                   writable : Enumerable(String) = [] of String,
                   @ddl : Bool = false,
                   functions : Enumerable(String)? = nil,
                   @max_rows : Int32 = 1000)
      @tables = {} of String => Array(String)?
      case tables
      in Hash
        tables.each { |table, cols| @tables[table.downcase] = cols.try(&.map(&.downcase)) }
      in Array
        tables.each { |table| @tables[table.downcase] = nil }
      end
      @writable = writable.map(&.downcase).to_set
      @functions = (functions || DEFAULT_FUNCTIONS).map(&.downcase).to_set
      raise ConfigError.new("max_rows must be positive") if @max_rows < 1
    end

    def writes? : Bool
      !@writable.empty? || @ddl
    end
  end

  # Configuration of a `Server`. The defaults allow nothing: no statements,
  # no ad-hoc SQL, no maintenance commands.
  class Config
    # Opened by the launcher *before* `cap_enter`, with
    # `Capsicum::SQLITE_WAL_RIGHTS` (`Capsicum.register_sqlite_dir`).
    property directory : ::FreeBSD::Capsicum::Directory
    # File name of the database inside `directory`.
    property database : String
    property statements : Hash(String, Statement) = {} of String => Statement
    property adhoc : AdHoc? = nil

    # Maintenance commands, each behind its own switch.
    property? allow_checkpoint : Bool = false
    property? allow_optimize : Bool = false
    property? allow_integrity_check : Bool = false
    property? allow_user_version : Bool = false
    # `begin_tx` / `commit` / `rollback`.
    property? allow_transactions : Bool = true
    # Put the message of SQLite errors into `SqlError#detail` (it may echo
    # SQL fragments or values: off by default).
    property? expose_errors : Bool = false

    # Reply and value caps. `max_reply_bytes` stays below privsep's default
    # `max_frame` (1 MiB).
    property max_reply_bytes : Int32 = 512 * 1024
    property max_value_bytes : Int32 = 256 * 1024
    property max_sql_length : Int32 = 8192
    property max_columns : Int32 = 64
    property max_params : Int32 = 100
    property max_cursors : Int32 = 4
    # Connections that may be pinned by read transactions and cursors at once.
    property max_readers : Int32 = 4

    # Time limits. All SQLite calls block the (single-threaded) process, so
    # `statement_timeout` is also the longest the service can be stalled by
    # one statement.
    property statement_timeout : Time::Span = 1.second
    property transaction_timeout : Time::Span = 5.seconds
    property cursor_timeout : Time::Span = 5.seconds
    property maintenance_timeout : Time::Span = 5.seconds
    # How long a call waits for the write lock (another session, or another
    # process holding SQLite's write lock) before it fails with `Busy`.
    property busy_timeout : Time::Span = 250.milliseconds

    # Connection limits (see `sqlite3_limit`) and the process-wide heap cap
    # (`sqlite3_hard_heap_limit64`).
    property max_expr_depth : Int32 = 50
    property hard_heap_limit : Int64 = 128_i64 * 1024 * 1024

    # WAL: pages between automatic checkpoints, size the WAL file is cut back
    # to after a reset, and the size above which new writes are refused until
    # a checkpoint shrinks it (a reader that never ends keeps the WAL from
    # resetting). `synchronous` is `normal` (default for WAL) or `full`.
    property wal_autocheckpoint : Int32 = 1000
    property journal_size_limit : Int64 = 16_i64 * 1024 * 1024
    property max_wal_bytes : Int64 = 64_i64 * 1024 * 1024
    property synchronous : String = "normal"

    def initialize(@directory : ::FreeBSD::Capsicum::Directory, @database : String)
    end

    def validate! : Nil
      raise ConfigError.new("database name must be a plain file name") if @database.empty? || @database.includes?('/') || @database.starts_with?('.')
      raise ConfigError.new("max_reply_bytes must stay below 900 KiB") unless 1024 <= @max_reply_bytes <= 900 * 1024
      raise ConfigError.new("max_value_bytes must fit the reply cap") unless 1 <= @max_value_bytes < @max_reply_bytes
      raise ConfigError.new("synchronous must be normal or full") unless {"normal", "full"}.includes?(@synchronous)
      raise ConfigError.new("max_readers must be at least 1") if @max_readers < 1
      @statements.each do |name, statement|
        raise ConfigError.new("statement name #{name.inspect} is empty") if name.empty?
        raise ConfigError.new("statement #{name}: max_rows above reply cap") if statement.max_rows > 100_000
      end
    end
  end
end
