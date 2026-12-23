require "../../pkg"
require "./api"

module FreeBSD::Services::Pkg
  # One progress step handed to the server (and sent as the `progress` event).
  record Progress, kind : String, package : String, current : Int64, total : Int64

  # libpkg event kinds forwarded as progress; everything else (debug output,
  # free-text notices, prompts) is dropped.
  PROGRESS_KINDS = [
    ::FreeBSD::Pkg::Event::Kind::Fetching, ::FreeBSD::Pkg::Event::Kind::FetchBegin,
    ::FreeBSD::Pkg::Event::Kind::FetchFinished, ::FreeBSD::Pkg::Event::Kind::PkgFetchBegin,
    ::FreeBSD::Pkg::Event::Kind::UpdateAdd, ::FreeBSD::Pkg::Event::Kind::UpdateRemove,
    ::FreeBSD::Pkg::Event::Kind::InstallBegin, ::FreeBSD::Pkg::Event::Kind::InstallFinished,
    ::FreeBSD::Pkg::Event::Kind::ExtractBegin, ::FreeBSD::Pkg::Event::Kind::ExtractFinished,
    ::FreeBSD::Pkg::Event::Kind::ProgressTick, ::FreeBSD::Pkg::Event::Kind::AlreadyInstalled,
    ::FreeBSD::Pkg::Event::Kind::Errno, ::FreeBSD::Pkg::Event::Kind::Error,
  ]

  # What the server needs from the package system. The default is
  # `LibpkgBackend`; the specs use a fake one.
  abstract class Backend
    # Names of the enabled repositories.
    abstract def enabled_repositories : Array(String)
    # The subset of *names* that is installed.
    abstract def installed(names : Array(String)) : Array(String)
    # Installs what is missing and returns the names that were installed.
    abstract def ensure(names : Array(String), update : Bool, &on_progress : Progress ->) : Array(String)
    # Refreshes the catalogs of the enabled repositories.
    abstract def update_catalog(&on_progress : Progress ->) : Nil
  end

  # The real thing: libpkg through `FreeBSD::Pkg` (with the sanitised
  # environment of `Pkg.init`). Needs root and a lockable pkg database.
  class LibpkgBackend < Backend
    def enabled_repositories : Array(String)
      names = [] of String
      ::FreeBSD::Pkg.init do
        names = ::FreeBSD::Pkg::Repo.all.select(&.enabled?).map(&.name)
      end
      names
    end

    def installed(names : Array(String)) : Array(String)
      found = [] of String
      ::FreeBSD::Pkg.init do
        ::FreeBSD::Pkg::Database.open do |db|
          found = names.select { |name| db.installed?(name) }
        end
      end
      found
    end

    def ensure(names : Array(String), update : Bool, &on_progress : Progress ->) : Array(String)
      relay = Relay.new(on_progress)
      ::FreeBSD::Pkg.ensure(names, update: update) { |event| relay.event(event) }
    end

    def update_catalog(&on_progress : Progress ->) : Nil
      relay = Relay.new(on_progress)
      ::FreeBSD::Pkg.init do
        ::FreeBSD::Pkg::EventCallbacks.register { |event| relay.event(event) }
        # No database is open while a catalog is refreshed (libpkg aborts otherwise).
        ::FreeBSD::Pkg::Repo.all.each { |repo| ::FreeBSD::Pkg::Database.update_repo(repo) if repo.enabled? }
      end
    end

    # Turns libpkg events into `Progress` values; byte ticks are only passed
    # on when the whole percent changes.
    # :nodoc:
    class Relay
      @last_percent = -1_i64

      def initialize(@sink : Progress ->)
      end

      def event(event : ::FreeBSD::Pkg::Event) : Nil
        kind = event.kind
        return unless PROGRESS_KINDS.includes?(kind)
        current = 0_i64
        total = 0_i64
        if kind.progress_tick?
          current = event.progress_current || 0_i64
          total = event.progress_total || 0_i64
          percent = total > 0 ? current * 100 // total : 0_i64
          return if percent == @last_percent
          @last_percent = percent
        elsif kind.update_add? || kind.update_remove?
          current = (event.update_done || 0).to_i64
          total = (event.update_total || 0).to_i64
        end
        package = event.package.try(&.name) || ""
        @sink.call(Progress.new(kind.to_s.underscore, package, current, total))
      end
    end
  end
end
