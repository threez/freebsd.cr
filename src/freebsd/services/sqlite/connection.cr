require "./native"
require "./config"
require "./api"

module FreeBSD::Services::Sqlite
  # :nodoc:
  # The authorizer for ad-hoc SQL: decides every action SQLite reports while
  # it compiles a statement. It counts the actions it saw, because a few
  # statements (`VACUUM`) are not reported at all; the server refuses a
  # statement that produced no action.
  class Policy
    include Native::Action

    getter seen = 0
    getter? denied = false

    def initialize(@adhoc : AdHoc)
    end

    def check(action : Int32, a1 : String?, a2 : String?, a3 : String?, a4 : String?) : Int32
      @seen += 1
      allowed = case action
                when SELECT, RECURSIVE then true
                when READ              then readable?(a1, a2, a3)
                when FUNCTION          then @adhoc.functions.includes?((a2 || "").downcase)
                when INSERT, DELETE, UPDATE
                  writable?(a1)
                when CREATE_INDEX, CREATE_TABLE, CREATE_TEMP_INDEX, CREATE_TEMP_TABLE,
                     CREATE_TEMP_TRIGGER, CREATE_TEMP_VIEW, CREATE_TRIGGER, CREATE_VIEW,
                     DROP_INDEX, DROP_TABLE, DROP_TEMP_INDEX, DROP_TEMP_TABLE,
                     DROP_TEMP_TRIGGER, DROP_TEMP_VIEW, DROP_TRIGGER, DROP_VIEW,
                     ALTER_TABLE, REINDEX, ANALYZE
                  @adhoc.ddl?
                else
                  # PRAGMA, ATTACH, DETACH, TRANSACTION, SAVEPOINT, virtual tables,
                  # and any action added by a later SQLite.
                  false
                end
      @denied = true unless allowed
      allowed ? Native::AUTH_OK : Native::AUTH_DENY
    end

    private def internal?(table : String?) : Bool
      return false unless table
      name = table.downcase
      name.starts_with?("sqlite_")
    end

    private def readable?(table : String?, column : String?, database : String?) : Bool
      return false unless table
      # No database: a CTE or subquery, not a stored table; what it reads is
      # authorized on its own.
      return true if database.nil?
      return @adhoc.ddl? if internal?(table)
      name = table.downcase
      return false unless @adhoc.tables.has_key?(name)
      # `nil` allows every column. An empty column name is a table-level read
      # (`count(*)`, rowid).
      columns = @adhoc.tables[name]
      return true unless columns
      col = (column || "").downcase
      col.empty? || columns.includes?(col)
    end

    private def writable?(table : String?) : Bool
      return false unless table
      return @adhoc.ddl? if internal?(table)
      @adhoc.writable.includes?(table.downcase)
    end
  end

  # :nodoc:
  # One SQLite connection, hardened. Only the service's own code runs
  # SQL on it; clients never hold a handle.
  class Connection
    @@authorizer = Native::AuthorizerFn.new do |data, action, arg1, arg2, arg3, arg4|
      policy = Box(Policy).unbox(data)
      policy.check(action, Connection.cstr(arg1), Connection.cstr(arg2), Connection.cstr(arg3), Connection.cstr(arg4))
    end

    @@progress = Native::ProgressFn.new do |data|
      Box(Connection).unbox(data).over_deadline? ? 1 : 0
    end

    getter handle : Native::Db
    getter path : String
    getter? readonly : Bool
    getter config : Config
    @deadline : Time::Instant? = nil
    @policy_box : Void*? = nil
    @policy : Policy? = nil
    @self_box : Void* = Pointer(Void).null
    @closed = false

    def self.cstr(ptr : UInt8*) : String?
      ptr.null? ? nil : String.new(ptr)
    end

    # `restricted: false` is for the launcher's own schema work (migrations):
    # no caps, no deadline.
    def initialize(@path : String, @readonly : Bool, @config : Config, restricted : Bool = true)
      flags = @readonly ? Native::OPEN_READONLY : (Native::OPEN_READWRITE | Native::OPEN_CREATE)
      db = Pointer(Void).null
      rc = Native.open_v2(@path.to_unsafe, pointerof(db), flags, Pointer(UInt8).null)
      @handle = db
      if rc != Native::OK
        Native.close_v2(db) unless db.null?
        @closed = true
        raise ConfigError.new("cannot open database #{@path}: SQLite error #{rc}")
      end
      begin
        harden(restricted)
      rescue ex
        close
        raise ex
      end
    end

    def close : Nil
      return if @closed
      @closed = true
      Native.set_authorizer(@handle, Pointer(Void).null, Pointer(Void).null)
      Native.progress_handler(@handle, 0, Pointer(Void).null, Pointer(Void).null)
      Native.close_v2(@handle)
    end

    def closed? : Bool
      @closed
    end

    private def harden(restricted : Bool) : Nil
      Native.extended_result_codes(@handle, 1)
      cfg = @config
      # No extension loading (from SQL or C), no trusting of schema-defined
      # functions, no shadow-table writes, no tokenizer tricks.
      db_config(Native::DBCONFIG_ENABLE_LOAD_EXTENSION, 0)
      db_config(Native::DBCONFIG_ENABLE_FTS3_TOKENIZER, 0)
      db_config(Native::DBCONFIG_TRUSTED_SCHEMA, 0)
      db_config(Native::DBCONFIG_DEFENSIVE, 1)
      if restricted
        Native.limit(@handle, Native::LIMIT_LENGTH, cfg.max_value_bytes)
        Native.limit(@handle, Native::LIMIT_SQL_LENGTH, cfg.max_sql_length)
        Native.limit(@handle, Native::LIMIT_COLUMN, cfg.max_columns)
        Native.limit(@handle, Native::LIMIT_EXPR_DEPTH, cfg.max_expr_depth)
        Native.limit(@handle, Native::LIMIT_COMPOUND_SELECT, 20)
        Native.limit(@handle, Native::LIMIT_VDBE_OP, 25_000)
        Native.limit(@handle, Native::LIMIT_FUNCTION_ARG, 16)
        Native.limit(@handle, Native::LIMIT_ATTACHED, 0)
        Native.limit(@handle, Native::LIMIT_LIKE_PATTERN_LENGTH, 256)
        Native.limit(@handle, Native::LIMIT_VARIABLE_NUMBER, cfg.max_params)
        Native.limit(@handle, Native::LIMIT_TRIGGER_DEPTH, 10)
        @self_box = Box.box(self)
        Native.progress_handler(@handle, 1000, @@progress.pointer, @self_box)
      end
      Native.busy_timeout(@handle, cfg.busy_timeout.total_milliseconds.to_i)
      # Sorts and CTEs must not need a temp file: `open(2)` is forbidden in
      # capability mode. The heap limit bounds the memory instead.
      exec("PRAGMA temp_store = MEMORY")
      exec("PRAGMA cell_size_check = ON")
      exec("PRAGMA foreign_keys = ON") unless @readonly
      exec("PRAGMA query_only = ON") if @readonly
    end

    private def db_config(op : Int32, value : Int32) : Nil
      current = 0
      Native.db_config(@handle, op, value, pointerof(current))
    end

    # ---- time limit -----------------------------------------------------

    def deadline=(value : Time::Instant?)
      @deadline = value
    end

    def over_deadline? : Bool
      if limit = @deadline
        Time.instant >= limit
      else
        false
      end
    end

    # Run the block with a statement deadline of `span` from now.
    def timed(span : Time::Span, & : -> T) : T forall T
      @deadline = Time.instant + span
      begin
        yield
      ensure
        @deadline = nil
      end
    end

    # ---- SQL ------------------------------------------------------------

    # Run trusted SQL (one or many statements, no rows wanted).
    def exec(sql : String) : Nil
      rc = Native.exec(@handle, sql.to_unsafe, Pointer(Void).null, Pointer(Void).null, Pointer(UInt8*).null)
      raise error(rc) unless rc == Native::OK
    end

    # First column of the first row of trusted SQL, as an integer.
    def scalar_int(sql : String) : Int64
      stmt = prepare(sql)
      begin
        rc = stmt.step
        raise error(rc) unless rc == Native::ROW
        Native.column_int64(stmt.handle, 0)
      ensure
        stmt.close
      end
    end

    def scalar_text(sql : String) : String
      stmt = prepare(sql)
      begin
        rc = stmt.step
        raise error(rc) unless rc == Native::ROW
        String.new(Native.column_text(stmt.handle, 0))
      ensure
        stmt.close
      end
    end

    def autocommit? : Bool
      Native.get_autocommit(@handle) != 0
    end

    # Prepare one statement. With `adhoc`, the authorizer is installed for the
    # duration of the call; the statement is refused when it has a tail
    # (more than one statement) or SQLite reported no action for it.
    def prepare(sql : String, adhoc : AdHoc? = nil) : Stmt
      policy = nil
      if adhoc
        policy = Policy.new(adhoc)
        @policy = policy
        box = Box.box(policy)
        @policy_box = box
        Native.set_authorizer(@handle, @@authorizer.pointer, box)
      end
      stmt = Pointer(Void).null
      tail = Pointer(UInt8).null
      begin
        rc = Native.prepare_v3(@handle, sql.to_unsafe, sql.bytesize, 0_u32, pointerof(stmt), pointerof(tail))
      ensure
        if adhoc
          Native.set_authorizer(@handle, Pointer(Void).null, Pointer(Void).null)
          @policy_box = nil
        end
      end
      unless rc == Native::OK
        raise Api::Denied.new(what: "sql") if policy.try(&.denied?)
        raise error(rc)
      end
      if stmt.null?
        raise Api::BadRequest.new(reason: "empty statement")
      end
      result = Stmt.new(self, stmt)
      if adhoc
        if tail_has_sql?(tail, sql)
          result.close
          raise Api::BadRequest.new(reason: "one statement only")
        end
        if policy && policy.seen == 0
          result.close
          raise Api::Denied.new(what: "sql")
        end
      end
      result
    end

    private def tail_has_sql?(tail : UInt8*, sql : String) : Bool
      return false if tail.null?
      limit = sql.to_unsafe + sql.bytesize
      while tail < limit
        byte = tail.value
        return true unless byte.chr.whitespace? || byte == ';'.ord || byte == 0
        tail += 1
      end
      false
    end

    # Map a SQLite result code (and the connection's extended code) to the
    # declared error the client sees. The SQL text and the values never go
    # into it; `expose_errors` adds SQLite's own message as `detail`.
    def error(rc : Int32) : Exception
      ext = Native.extended_errcode(@handle)
      ext = rc if ext == 0 || (ext & 0xff) != (rc & 0xff)
      Connection.translate(rc, ext, @config.expose_errors? ? Connection.cstr(Native.errmsg(@handle)) : nil)
    end

    def self.translate(rc : Int32, ext : Int32, detail : String?) : Exception
      case rc & 0xff
      when Native::CONSTRAINT           then Api::Constraint.new(code: ext, kind: constraint_kind(ext))
      when Native::BUSY, Native::LOCKED then Api::Busy.new
      when Native::READONLY             then Api::ReadOnly.new
      when Native::TOOBIG               then Api::TooLarge.new(what: "value")
      when Native::NOMEM                then Api::TooLarge.new(what: "memory")
      when Native::INTERRUPT            then Api::TimedOut.new(what: "statement")
      when Native::AUTH                 then Api::Denied.new(what: "sql")
      else
        Api::SqlError.new(code: ext, detail: detail)
      end
    end

    private def self.constraint_kind(ext : Int32) : String
      case ext >> 8
      when 1 then "check"
      when 3 then "foreign_key"
      when 5 then "not_null"
      when 6 then "primary_key"
      when 8 then "unique"
      else        "other"
      end
    end

    # `sqlite3_wal_checkpoint_v2`. Returns `{rc, log_frames, checkpointed}`.
    def checkpoint(mode : Int32) : {Int32, Int32, Int32}
      log = 0
      done = 0
      rc = Native.wal_checkpoint_v2(@handle, Pointer(UInt8).null, mode, pointerof(log), pointerof(done))
      {rc, log, done}
    end

    def changes : Int64
      Native.changes64(@handle)
    end

    def last_insert_rowid : Int64
      Native.last_insert_rowid(@handle)
    end

    def busy_timeout=(span : Time::Span)
      Native.busy_timeout(@handle, span.total_milliseconds.to_i)
    end
  end

  # :nodoc:
  # A prepared statement with row extraction under the reply caps.
  class Stmt
    getter handle : Native::Stmt
    getter conn : Connection
    @peeked : Array(Value)? = nil
    @closed = false

    def initialize(@conn : Connection, @handle : Native::Stmt)
    end

    def close : Nil
      return if @closed
      @closed = true
      Native.finalize(@handle)
    end

    def step : Int32
      Native.step(@handle)
    end

    def read_only? : Bool
      Native.stmt_readonly(@handle) != 0
    end

    def columns : Array(String)
      Array(String).new(Native.column_count(@handle)) { |i| String.new(Native.column_name(@handle, i)) }
    end

    # Bind `params`: positional values map to `?1`..`?n`, named ones to
    # their `:name`/`@name`/`$name` parameter.
    def bind(params : Params, max_value : Int32) : Nil
      count = Native.bind_parameter_count(@handle)
      names = params.names
      if names.nil? && params.values.size != count
        raise Api::BadRequest.new(reason: "parameter count")
      end
      params.values.each_with_index do |value, i|
        index = if names
                  name = names[i]
                  Stmt.parameter_index(@handle, name)
                else
                  i + 1
                end
        raise Api::BadRequest.new(reason: "unknown parameter") if index == 0
        rc = bind_value(index, value, max_value)
        raise @conn.error(rc) unless rc == Native::OK
      end
    end

    private def bind_value(index : Int32, value : Value, max_value : Int32) : Int32
      case value
      in Nil     then Native.bind_null(@handle, index)
      in Int64   then Native.bind_int64(@handle, index, value)
      in Float64 then Native.bind_double(@handle, index, value)
      in String
        raise Api::TooLarge.new(what: "value") if value.bytesize > max_value
        Native.bind_text64(@handle, index, value.to_unsafe, value.bytesize.to_u64, Native::TRANSIENT, Native::UTF8)
      in Bytes
        raise Api::TooLarge.new(what: "value") if value.size > max_value
        if value.empty?
          Native.bind_zeroblob(@handle, index, 0)
        else
          Native.bind_blob64(@handle, index, value.to_unsafe, value.size.to_u64, Native::TRANSIENT)
        end
      end
    end

    protected def self.parameter_index(handle : Native::Stmt, name : String) : Int32
      raise Api::BadRequest.new(reason: "bad parameter name") if name.empty? || name.includes?('\0')
      candidates = {':', '@', '$'}.includes?(name[0]) ? [name] : [":#{name}", "@#{name}", "$#{name}"]
      candidates.each do |candidate|
        index = Native.bind_parameter_index(handle, candidate.to_unsafe)
        return index if index != 0
      end
      0
    end

    # Step up to `max_rows` rows, stopping before the reply would exceed
    # `max_bytes`. Returns the rows and whether the statement is exhausted;
    # a row that did not fit is kept for the next call.
    def rows(max_rows : Int32, max_bytes : Int32) : {Array(Array(Value)), Bool}
      out_rows = [] of Array(Value)
      bytes = 0
      done = false
      loop do
        row = @peeked
        if row
          @peeked = nil
        else
          rc = step
          case rc
          when Native::ROW then row = extract
          when Native::DONE
            done = true
            break
          else
            raise @conn.error(rc)
          end
        end
        size = 64 + row.sum { |cell| ValueCodec.size_of(cell) }
        if out_rows.empty? && size > max_bytes
          raise Api::TooLarge.new(what: "row")
        end
        if out_rows.size >= max_rows || bytes + size > max_bytes
          @peeked = row
          break
        end
        out_rows << row
        bytes += size
      end
      {out_rows, done}
    end

    def pending? : Bool
      !@peeked.nil?
    end

    private def extract : Array(Value)
      n = Native.column_count(@handle)
      Array(Value).new(n) do |i|
        case Native.column_type(@handle, i)
        when Native::TYPE_INTEGER then Native.column_int64(@handle, i).as(Value)
        when Native::TYPE_FLOAT   then Native.column_double(@handle, i).as(Value)
        when Native::TYPE_TEXT
          ptr = Native.column_text(@handle, i)
          size = Native.column_bytes(@handle, i)
          String.new(ptr, size).as(Value)
        when Native::TYPE_BLOB
          size = Native.column_bytes(@handle, i)
          if size == 0
            Bytes.empty.as(Value)
          else
            Bytes.new(Native.column_blob(@handle, i), size).dup.as(Value)
          end
        else
          nil.as(Value)
        end
      end
    end
  end
end
