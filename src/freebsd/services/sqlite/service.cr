require "./core"
require "./handler"

module FreeBSD::Services::Sqlite
  # The database of one service process, opened once and shared by the
  # sessions of all its client edges.
  #
  # `Service.new { config }` takes the `Config` as a block so the database is
  # opened **when it is first needed**: for a process of a `Sandbox.define`
  # graph that is when its edges are built, after `cap_enter` and with the
  # `sqlite` directive's directory descriptor open; for a standalone daemon,
  # call `#open` after `sandbox!` to fail at startup instead of at the first
  # client. `migrations:` run once, right after the open (see
  # `Core#apply_migrations`).
  #
  # ```
  # SERVICE = FreeBSD::Services::Sqlite::Service.new(migrations: ["CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)"]) do
  #   config = FreeBSD::Services::Sqlite::Config.new(FreeBSD::Sandbox::Processes::Db.dir, "notes.db")
  #   config.statements["add"] = FreeBSD::Services::Sqlite::Statement.write("INSERT INTO notes (body) VALUES (?1)")
  #   config
  # end
  #
  # FreeBSD::Sandbox.define do
  #   talks_to :db
  #   process :db do
  #     sqlite "dir", "/var/db/notes" # opens + registers the directory
  #     serves FreeBSD::Services::Sqlite::Api, with: ->(edge : FreeBSD::Privsep::Edge) { SERVICE.handler(edge) }
  #   end
  # end
  # ```
  class Service
    @core : Core? = nil
    @config : -> Config

    def initialize(@migrations : Array(String)? = nil, &@config : -> Config)
    end

    # The shared database, opened (and migrated) on first use.
    def core : Core
      @core ||= begin
        core = Core.new(@config.call)
        begin
          @migrations.try { |migrations| core.apply_migrations(migrations) }
        rescue ex
          core.close
          raise ex
        end
        core
      end
    end

    # Open the database now.
    def open : self
      core
      self
    end

    def open? : Bool
      !@core.nil?
    end

    # The session for `edge` (one per client). `edge` is passed by privsep;
    # the session learns it again when the edge starts.
    def handler(edge : ::FreeBSD::Privsep::Edge) : Server
      Server.new(core)
    end

    # The factory for `Privsep::Daemon.new(Api, service.factory, ...)`.
    def factory : Proc(::FreeBSD::Privsep::Edge, Server)
      ->(edge : ::FreeBSD::Privsep::Edge) { handler(edge) }
    end

    # Close the database; sessions end and open transactions roll back.
    def close : Nil
      @core.try(&.close)
      @core = nil
    end
  end
end
