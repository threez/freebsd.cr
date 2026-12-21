require "../../capsicum/integrate/sqlite"
require "./connection"

module FreeBSD::Services::Sqlite
  # The database engine shared by all sessions of a service: one writer
  # connection, a small pool of read-only connections, the write lock, the
  # janitor that enforces the transaction and cursor time limits.
  #
  # Why this shape (and not a connection per client):
  #
  # * SQLite has one writer at a time anyway. A single writer connection makes
  #   the write order explicit and keeps the number of open files fixed.
  # * In WAL mode readers never block the writer and the writer never blocks
  #   readers, so reads get their own connections; a read transaction or a
  #   cursor pins one for its life (a snapshot), a plain read takes one for
  #   the length of the call.
  # * The number of connections is bounded by the configuration, not by the
  #   number of clients: a client cannot make the service open files.
  class Core
    getter config : Config
    getter writer : Connection
    getter path : String
    @free_readers = [] of Connection
    @readers_total = 0
    @owner : Server? = nil
    @sessions = [] of Server
    @closed = false

    def initialize(@config : Config)
      @config.validate!
      @path = File.join(@config.directory.base, @config.database)
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        ::FreeBSD::Capsicum.register_directory(@config.directory)
        ::FreeBSD::Capsicum.install_sqlite_vfs_openat
      {% end %}
      Native.hard_heap_limit64(@config.hard_heap_limit) if @config.hard_heap_limit > 0
      @writer = Connection.new(@path, false, @config)
      begin
        setup_wal
      rescue ex
        @writer.close
        raise ex
      end
      start_janitor
    end

    # The Handler picks WAL itself; clients cannot (PRAGMA is never allowed).
    private def setup_wal : Nil
      mode = @writer.scalar_text("PRAGMA journal_mode = WAL")
      raise ConfigError.new("database did not switch to WAL (got #{mode})") unless mode.downcase == "wal"
      @writer.exec("PRAGMA synchronous = #{@config.synchronous}")
      @writer.exec("PRAGMA wal_autocheckpoint = #{@config.wal_autocheckpoint}")
      @writer.exec("PRAGMA journal_size_limit = #{@config.journal_size_limit}")
    end

    def add_session(session : Server) : Nil
      @sessions << session
    end

    def remove_session(session : Server) : Nil
      @sessions.reject!(&.same?(session))
    end

    # ---- schema ----------------------------------------------------------

    # Apply `migrations` in order, each exactly once: migration `i` (counting
    # from 1) runs when `PRAGMA user_version` is below `i`, inside one
    # transaction that also sets `user_version = i`. Meant for the launcher,
    # before it serves; uses its own unrestricted connection. Raises
    # `MigrationError` (nothing of the failed step is kept).
    def apply_migrations(migrations : Array(String)) : Int64
      conn = Connection.new(@path, false, @config, restricted: false)
      begin
        version = conn.scalar_int("PRAGMA user_version")
        migrations.each_with_index do |sql, i|
          next if version > i
          begin
            conn.exec("BEGIN IMMEDIATE")
            conn.exec(sql)
            conn.exec("PRAGMA user_version = #{i + 1}")
            conn.exec("COMMIT")
            version = (i + 1).to_i64
          rescue ex
            cause = Connection.cstr(Native.errmsg(conn.handle))
            conn.exec("ROLLBACK") rescue nil
            raise MigrationError.new("migration #{i + 1} failed: #{cause || ex.class.name}")
          end
        end
        version
      ensure
        conn.close
      end
    end

    # ---- write lock --------------------------------------------------------

    # Take the writer connection for `session`, waiting up to `busy_timeout`.
    def acquire_writer(session : Server) : Connection
      return @writer if @owner.same?(session)
      deadline = Time.instant + @config.busy_timeout
      while @owner
        raise Api::Busy.new if Time.instant >= deadline
        sleep 2.milliseconds
      end
      @owner = session
      @writer
    end

    def release_writer(session : Server) : Nil
      @owner = nil if @owner.same?(session)
    end

    def writer_owner : Server?
      @owner
    end

    # Size of the `-wal` file, from the directory descriptor.
    def wal_bytes : Int64
      @config.directory.info?(@config.database + "-wal").try(&.size) || 0_i64
    end

    # Refuse new writes while the WAL is above `max_wal_bytes`. Something that
    # never ends (a reader in another process) keeps SQLite from resetting
    # the log, so it only grows; first try to cut it back with a TRUNCATE
    # checkpoint (no waiting), then give up with `TooLarge("wal")`. The
    # writer must be owned by the caller and not inside a transaction.
    def check_wal! : Nil
      limit = @config.max_wal_bytes
      return if limit <= 0 || wal_bytes <= limit
      @writer.busy_timeout = 0.seconds
      begin
        @writer.checkpoint(Native::CHECKPOINT_TRUNCATE)
      ensure
        @writer.busy_timeout = @config.busy_timeout
      end
      raise Api::TooLarge.new(what: "wal") if wal_bytes > limit
    end

    # ---- readers -----------------------------------------------------------

    def acquire_reader : Connection
      if conn = @free_readers.pop?
        return conn
      end
      raise Api::Busy.new if @readers_total >= @config.max_readers
      conn = Connection.new(@path, true, @config)
      @readers_total += 1
      conn
    end

    def release_reader(conn : Connection) : Nil
      conn.deadline = nil
      unless conn.autocommit?
        begin
          conn.exec("ROLLBACK")
        rescue
          conn.close
          @readers_total -= 1
          return
        end
      end
      @free_readers << conn
    end

    # ---- janitor -----------------------------------------------------------

    private def start_janitor : Nil
      spawn(name: "sqlite janitor") do
        until @closed
          sleep 25.milliseconds
          now = Time.instant
          @sessions.dup.each(&.expire(now))
        end
      end
    end

    def close : Nil
      return if @closed
      @closed = true
      @sessions.dup.each(&.end_session)
      @free_readers.each(&.close)
      @free_readers.clear
      @writer.close
    end

    def closed? : Bool
      @closed
    end
  end
end
