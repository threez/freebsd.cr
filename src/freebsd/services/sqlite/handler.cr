require "./core"

module FreeBSD::Services::Sqlite
  # :nodoc:
  class Cursor
    getter id : Int64
    getter stmt : Stmt
    getter conn : Connection
    getter max_rows : Int32
    getter columns : Array(String)
    # True when the connection was taken from the reader pool for this cursor
    # alone (not shared with a transaction).
    getter? pinned : Bool
    property deadline : Time::Instant

    def initialize(@id, @stmt, @conn, @max_rows, @columns, @pinned, @deadline)
    end
  end

  # The server of `Api`: one *session* (a client's transaction and cursors)
  # on top of a shared `Core` (the connections).
  #
  # **One `Server` per client edge.** Privsep builds a handler per edge
  # (`serves Api, with: ->(edge : Privsep::Edge) { service.handler(edge) }` in
  # a `Sandbox.define` graph, the same factory with `Privsep::Daemon`), so a
  # session is exactly one client: its transaction and cursors are not
  # visible to any other. When the edge goes away (EOF, trap, close) privsep
  # calls `on_edge_closed` and the session rolls its transaction back and
  # closes its cursors. The number of sessions is the number of edges, which
  # `Daemon`'s `max_clients` (or the declared graph) bounds.
  #
  # Build servers through a `Service` (it opens the database once, lazily,
  # and hands every edge its session), or by hand over a shared `Core`:
  #
  # ```
  # core = FreeBSD::Services::Sqlite::Core.new(config)
  # core.apply_migrations(["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"])
  # a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
  # FreeBSD::Privsep::Edge.new(b, peer: "app", local: "db", dispatcher: Server.new(core)).start
  # ```
  #
  # `Server.new(config)` opens a private `Core` for a single client (handy in
  # tests); `#close` closes whatever `Core` the server uses.
  #
  # Constraint violations, busy replies and expired transactions are declared
  # `benign` errors: they do not spend the edge's `error_budget`, so an
  # ordinary client is not trapped for hitting them (the rate and in-flight
  # limits still apply; denials and unknown names still count).
  class Server < Api::Handler
    getter core : Core
    getter edge : ::FreeBSD::Privsep::Edge? = nil
    @tx : Symbol? = nil
    @tx_conn : Connection? = nil
    @tx_deadline : Time::Instant? = nil
    @cursors = {} of Int64 => Cursor
    @next_cursor = 1_i64
    # One-shot notices that the janitor ended a transaction / cursor.
    @tx_expired = false
    @cursors_expired = Set(Int64).new
    @ended = false

    # A session on the shared `core`.
    def initialize(@core : Core)
    end

    # A session on a private `Core` opened from `config`.
    def initialize(config : Config)
      @core = Core.new(config)
    end

    def config : Config
      @core.config
    end

    def apply_migrations(migrations : Array(String)) : Int64
      @core.apply_migrations(migrations)
    end

    # Close the database (all sessions end; open transactions roll back).
    def close : Nil
      @core.close
    end

    # The session becomes live when its edge starts.
    protected def on_edge_opened(edge : ::FreeBSD::Privsep::Edge) : Nil
      if (known = @edge) && !known.same?(edge)
        raise Error.new("a Sqlite::Server is one session: build one per edge (Service#handler)")
      end
      @edge = edge
      @core.add_session(self)
    end

    # The client is gone: roll back, close cursors, release the write lock.
    protected def on_edge_closed(edge : ::FreeBSD::Privsep::Edge) : Nil
      end_session if @edge.same?(edge)
    end

    # ---- statements ------------------------------------------------------

    def run(name : String, params : Params) : Result
      check_live!
      st = config.statements[name]? || raise Api::NotFound.new(name: name)
      execute(st.sql, params, write: st.write?, max_rows: st.max_rows, adhoc: nil)
    end

    def exec(sql : String, params : Params) : Result
      check_live!
      adhoc = config.adhoc || raise Api::Denied.new(what: "adhoc")
      raise Api::TooLarge.new(what: "sql") if sql.bytesize > config.max_sql_length
      execute(sql, params, write: adhoc.writes?, max_rows: adhoc.max_rows, adhoc: adhoc)
    end

    private def execute(sql : String, params : Params, write : Bool, max_rows : Int32, adhoc : AdHoc?) : Result
      raise Api::TooLarge.new(what: "params") if params.size > config.max_params
      raise Api::ReadOnly.new if write && @tx == :read
      begin
        with_connection(write) do |conn|
          stmt = conn.prepare(sql, adhoc)
          begin
            stmt.bind(params, config.max_value_bytes)
            # A statement that is configured (or allowed) as a read must be one.
            raise Api::Denied.new(what: "write") if !write && !stmt.read_only?
            conn.timed(config.statement_timeout) do
              # `RETURNING` does all of its changes in the first step: a write
              # that is cut short would stay, so it runs under a savepoint.
              write && stmt.columns.size > 0 ? collect_atomic(conn, stmt, max_rows) : collect(conn, stmt, max_rows)
            end
          ensure
            stmt.close
          end
        end
      rescue ex
        sync_tx
        raise ex
      end
    end

    private def collect_atomic(conn : Connection, stmt : Stmt, max_rows : Int32) : Result
      conn.exec("SAVEPOINT returning_cap")
      begin
        result = collect(conn, stmt, max_rows)
      rescue ex
        stmt.close
        conn.exec("ROLLBACK TO returning_cap") rescue nil
        conn.exec("RELEASE returning_cap") rescue nil
        raise ex
      end
      conn.exec("RELEASE returning_cap")
      result
    end

    private def collect(conn : Connection, stmt : Stmt, max_rows : Int32) : Result
      columns = stmt.columns
      rows, done = stmt.rows(max_rows, config.max_reply_bytes)
      if !done && !stmt.read_only?
        # A write cut short is undone by `collect_atomic`.
        raise Api::TooLarge.new(what: "rows")
      end
      if stmt.read_only?
        Result.new(columns, rows, !done)
      else
        Result.new(columns, rows, !done, conn.changes, conn.last_insert_rowid)
      end
    end

    # Run `block` on the connection that fits: the transaction's, the
    # writer (autocommit write), or a pooled reader.
    private def with_connection(write : Bool, & : Connection -> T) : T forall T
      case @tx
      when :write
        yield @core.writer
      when :read
        yield tx_connection
      else
        if write
          conn = @core.acquire_writer(self)
          begin
            raise Api::BadRequest.new(reason: "session closed") if @ended
            @core.check_wal!
            yield conn
          ensure
            @core.release_writer(self)
          end
        else
          conn = @core.acquire_reader
          begin
            yield conn
          ensure
            @core.release_reader(conn)
          end
        end
      end
    end

    # ---- cursors -----------------------------------------------------------

    def open_cursor(name : String, params : Params) : Int64
      check_live!
      st = config.statements[name]? || raise Api::NotFound.new(name: name)
      raise Api::BadRequest.new(reason: "cursor on a write statement") if st.write?
      raise Api::TooLarge.new(what: "cursors") if @cursors.size >= config.max_cursors
      raise Api::TooLarge.new(what: "params") if params.size > config.max_params
      pinned = false
      conn = case @tx
             when :write then @core.writer
             when :read  then tx_connection
             else
               pinned = true
               @core.acquire_reader
             end
      stmt = nil
      begin
        stmt = conn.prepare(st.sql)
        stmt.bind(params, config.max_value_bytes)
        raise Api::Denied.new(what: "write") unless stmt.read_only?
      rescue ex
        stmt.try(&.close)
        @core.release_reader(conn) if pinned
        raise ex
      end
      id = @next_cursor
      @next_cursor += 1
      @cursors[id] = Cursor.new(id, stmt, conn, st.max_rows, stmt.columns, pinned,
        Time.instant + config.cursor_timeout)
      id
    end

    def fetch(cursor : Int64, n : Int32) : Result
      if @cursors_expired.delete(cursor)
        raise Api::TimedOut.new(what: "cursor")
      end
      cur = @cursors[cursor]? || raise Api::NotFound.new(name: "cursor")
      raise Api::BadRequest.new(reason: "n must be positive") if n < 1
      begin
        rows, done = cur.conn.timed(config.statement_timeout) do
          cur.stmt.rows(Math.min(n, cur.max_rows), config.max_reply_bytes)
        end
      rescue ex
        drop_cursor(cur)
        raise ex
      end
      if done
        drop_cursor(cur)
      else
        cur.deadline = Time.instant + config.cursor_timeout
      end
      Result.new(cur.columns, rows, !done)
    end

    def close_cursor(cursor : Int64) : Nil
      @cursors_expired.delete(cursor)
      if cur = @cursors[cursor]?
        drop_cursor(cur)
      end
      nil
    end

    private def tx_connection : Connection
      @tx_conn || raise Api::BadRequest.new(reason: "no transaction")
    end

    private def drop_cursors_on(conn : Connection) : Nil
      @cursors.values.each { |cur| drop_cursor(cur) if cur.conn.same?(conn) }
    end

    private def drop_cursor(cur : Cursor) : Nil
      @cursors.delete(cur.id)
      cur.stmt.close
      @core.release_reader(cur.conn) if cur.pinned?
    end

    # ---- transactions -----------------------------------------------------

    def begin_tx(mode : String) : Nil
      check_live!
      raise Api::Denied.new(what: "transaction") unless config.allow_transactions?
      raise Api::BadRequest.new(reason: "transaction already open") if @tx
      case mode
      when "read"
        conn = @core.acquire_reader
        begin
          conn.exec("BEGIN")
          # Take the snapshot now: the first read starts it.
          conn.scalar_int("SELECT count(*) FROM sqlite_master")
        rescue ex
          conn.exec("ROLLBACK") rescue nil
          @core.release_reader(conn)
          raise ex
        end
        @tx = :read
        @tx_conn = conn
      when "write"
        conn = @core.acquire_writer(self)
        begin
          raise Api::BadRequest.new(reason: "session closed") if @ended
          @core.check_wal!
          conn.exec("BEGIN IMMEDIATE")
        rescue ex
          @core.release_writer(self)
          raise ex
        end
        @tx = :write
        @tx_conn = conn
      else
        raise Api::BadRequest.new(reason: "unknown transaction mode")
      end
      @tx_deadline = Time.instant + config.transaction_timeout
      nil
    end

    def commit : Nil
      check_expired!
      raise Api::Denied.new(what: "transaction") unless config.allow_transactions?
      finish_tx(commit: true)
    end

    def rollback : Nil
      if @tx_expired
        @tx_expired = false
        return
      end
      finish_tx(commit: false) if @tx
      nil
    end

    private def finish_tx(commit : Bool) : Nil
      conn = @tx_conn || raise Api::BadRequest.new(reason: "no transaction")
      kind = @tx
      # Statements must be gone before the transaction ends.
      drop_cursors_on(conn)
      failure = nil
      begin
        conn.exec(commit ? "COMMIT" : "ROLLBACK")
      rescue ex
        failure = ex
        conn.exec("ROLLBACK") rescue nil
      end
      reset_tx(conn, kind)
      raise failure if failure
    end

    private def reset_tx(conn : Connection, kind : Symbol?) : Nil
      @tx = nil
      @tx_conn = nil
      @tx_deadline = nil
      if kind == :write
        @core.release_writer(self)
      elsif kind == :read
        @core.release_reader(conn)
      end
    end

    # After an error: SQLite rolls a transaction back by itself in a few
    # cases (an interrupt, some I/O errors). Notice, and free what it held.
    private def sync_tx : Nil
      return unless (kind = @tx) && (conn = @tx_conn)
      return unless conn.autocommit?
      drop_cursors_on(conn)
      reset_tx(conn, kind)
      @tx_expired = true
    end

    # ---- limits, disconnect -------------------------------------------------

    # :nodoc:
    # Called by the janitor.
    def expire(now : Time::Instant) : Nil
      if (deadline = @tx_deadline) && now >= deadline && (conn = @tx_conn)
        kind = @tx
        drop_cursors_on(conn)
        conn.exec("ROLLBACK") rescue nil
        reset_tx(conn, kind)
        @tx_expired = true
      end
      @cursors.values.each do |cur|
        if now >= cur.deadline
          drop_cursor(cur)
          @cursors_expired << cur.id
        end
      end
    end

    private def check_live! : Nil
      raise Api::BadRequest.new(reason: "session closed") if @ended
      check_expired!
    end

    # A session whose core was closed (or whose edge is gone) must not touch
    # the connections: they are closed.
    private def check_open! : Nil
      raise Api::BadRequest.new(reason: "session closed") if @ended
    end

    private def check_expired! : Nil
      if @tx_expired
        @tx_expired = false
        raise Api::TimedOut.new(what: "transaction")
      end
    end

    # :nodoc:
    # The client is gone (or the service closes): roll back, close cursors.
    def end_session : Nil
      @ended = true
      @cursors.values.each { |cur| drop_cursor(cur) }
      if (conn = @tx_conn) && (kind = @tx)
        conn.exec("ROLLBACK") rescue nil
        reset_tx(conn, kind)
      end
      @core.release_writer(self)
      @core.remove_session(self)
    end

    # ---- maintenance (each behind its flag) --------------------------------

    def user_version : Int64
      raise Api::Denied.new(what: "user_version") unless config.allow_user_version?
      check_open!
      with_connection(false) do |conn|
        conn.scalar_int("PRAGMA user_version").to_i32!.to_u32!.to_i64
      end
    end

    def checkpoint(mode : String) : Checkpoint
      raise Api::Denied.new(what: "checkpoint") unless config.allow_checkpoint?
      check_open!
      kind = case mode
             when "passive"  then Native::CHECKPOINT_PASSIVE
             when "full"     then Native::CHECKPOINT_FULL
             when "restart"  then Native::CHECKPOINT_RESTART
             when "truncate" then Native::CHECKPOINT_TRUNCATE
             else
               raise Api::BadRequest.new(reason: "unknown checkpoint mode")
             end
      raise Api::BadRequest.new(reason: "checkpoint inside a write transaction") if @tx == :write
      conn = @core.acquire_writer(self)
      begin
        rc, log, done = conn.timed(config.maintenance_timeout) { conn.checkpoint(kind) }
        unless rc == Native::OK || rc == Native::BUSY
          raise conn.error(rc)
        end
        Checkpoint.new(busy: rc == Native::BUSY, log: Math.max(log, 0).to_i64, checkpointed: Math.max(done, 0).to_i64)
      ensure
        @core.release_writer(self)
      end
    end

    def optimize : Nil
      raise Api::Denied.new(what: "optimize") unless config.allow_optimize?
      check_open!
      raise Api::BadRequest.new(reason: "optimize inside a transaction") if @tx
      conn = @core.acquire_writer(self)
      begin
        conn.timed(config.maintenance_timeout) { conn.exec("PRAGMA optimize") }
      ensure
        @core.release_writer(self)
      end
    end

    def integrity_check : Bool
      raise Api::Denied.new(what: "integrity_check") unless config.allow_integrity_check?
      check_open!
      with_connection(false) do |conn|
        conn.timed(config.maintenance_timeout) { conn.scalar_text("PRAGMA integrity_check(1)") == "ok" }
      end
    end
  end
end
