require "file_utils"
require "../../pkg"
require "../../release"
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

    # Names of the enabled repositories configured with `signature_type:
    # none`.
    def unsigned_repositories : Array(String)
      [] of String
    end

    # Installed packages that were not installed as a dependency.
    def explicit : Array(String)
      raise ::FreeBSD::Pkg::Error.new("explicit: not supported by this backend")
    end

    # Removes the installed packages of *names*; returns the names removed.
    def remove(names : Array(String), &_on_progress : Progress ->) : Array(String)
      raise ::FreeBSD::Pkg::Error.new("remove: not supported by this backend")
    end

    # Removes unneeded automatic dependencies; returns their names.
    def autoremove(&_on_progress : Progress ->) : Array(String)
      raise ::FreeBSD::Pkg::Error.new("autoremove: not supported by this backend")
    end

    # Downloads *url* (at most *max_bytes*, every redirect `https`), checks
    # *sha256*, asks *allowed* whether the package name inside may be
    # installed, and installs it. Returns the package name. Raises
    # `ChecksumMismatch` when the digest differs and `Denied` when *allowed*
    # says no; nothing is installed in either case.
    def install_url(url : String, sha256 : String, max_bytes : Int64, allowed : String -> Bool,
                    &_on_progress : Progress ->) : String
      raise ::FreeBSD::Pkg::Error.new("install_url: not supported by this backend")
    end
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

    def unsigned_repositories : Array(String)
      names = [] of String
      ::FreeBSD::Pkg.init do
        names = ::FreeBSD::Pkg::Repo.all.select { |repo| repo.enabled? && !repo.signed? }.map(&.name)
      end
      names
    end

    def explicit : Array(String)
      names = [] of String
      ::FreeBSD::Pkg.init do
        ::FreeBSD::Pkg::Database.open do |db|
          db.each { |pkg| names << pkg.name unless pkg.automatic? }
        end
      end
      names.sort
    end

    def remove(names : Array(String), &on_progress : Progress ->) : Array(String)
      relay = Relay.new(on_progress)
      removed = [] of String
      ::FreeBSD::Pkg.init do
        ::FreeBSD::Pkg::EventCallbacks.register { |event| relay.event(event) }
        ::FreeBSD::Pkg::Database.open do |db|
          present = names.select { |name| db.installed?(name) }
          next if present.empty?
          db.with_advisory_lock do
            ::FreeBSD::Pkg::Jobs.remove(db, present, match: ::FreeBSD::Pkg::MatchType::Exact) do |jobs|
              jobs.solve
              jobs.apply
            end
          end
          removed = present
        end
      end
      removed
    end

    def autoremove(&on_progress : Progress ->) : Array(String)
      relay = Relay.new(on_progress)
      removed = [] of String
      ::FreeBSD::Pkg.init do
        ::FreeBSD::Pkg::EventCallbacks.register { |event| relay.event(event) }
        ::FreeBSD::Pkg::Database.open do |db|
          db.with_advisory_lock do
            ::FreeBSD::Pkg::Jobs.autoremove(db) do |jobs|
              jobs.solve
              jobs.each_result { |result| removed << result.new_package.name }
              jobs.apply if jobs.count > 0
            end
          end
        end
      end
      removed
    end

    def install_url(url : String, sha256 : String, max_bytes : Int64, allowed : String -> Bool,
                    &on_progress : Progress ->) : String
      relay = Relay.new(on_progress)
      dir = File.join("/var/tmp", "pkgsvc-#{Process.pid}-#{Random::Secure.hex(8)}")
      Dir.mkdir(dir, 0o700)
      begin
        path = File.join(dir, "package.pkg")
        check = ::FreeBSD::Release::UrlCheck.new { |next_url| redirect_ok!(next_url) }
        begin
          ::FreeBSD::Release::Http.download(url, path, resume: false, max_bytes: max_bytes,
            deadline: 10.minutes, url_check: check,
            checksum: ::FreeBSD::Release::Checksum.new(::FreeBSD::Release::Algorithm::Sha256, sha256))
        rescue ::FreeBSD::Release::ChecksumMismatchError
          raise Api::ChecksumMismatch.new
        end
        name = ""
        ::FreeBSD::Pkg.init do
          ::FreeBSD::Pkg::EventCallbacks.register { |event| relay.event(event) }
          name = ::FreeBSD::Pkg::Package.open_file(path).name
          raise Api::Denied.new(reason: "name") unless allowed.call(name)
          ::FreeBSD::Pkg::Database.open(::FreeBSD::Pkg::Database::Type::MaybeRemote) do |db|
            db.with_advisory_lock { db.add(path) }
          end
        end
        name
      ensure
        FileUtils.rm_rf(dir)
      end
    end

    private def redirect_ok!(url : String) : Nil
      uri = URI.parse(url)
      raise ::FreeBSD::Release::DownloadError.new("redirect to a non-https URL", url) unless uri.scheme == "https" && uri.user.nil? && uri.password.nil?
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
