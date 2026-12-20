module FreeBSD::Pkg
  # Where the real `pkg` binary lives once the `ports-mgmt/pkg` package is
  # installed.
  PKG_BINARY = "/usr/local/sbin/pkg"
  # The base-system stub that only knows how to `bootstrap` the real pkg.
  PKG_STUB = "/usr/sbin/pkg"

  # Pure decision logic behind `Pkg.ensure`; needs no libpkg state, so it is
  # unit-testable anywhere.
  module Ensure
    # Names from *wanted* that are not in *installed*, in the order given and
    # without duplicates. Blank names are ignored.
    def self.missing(wanted : Enumerable(String), installed : Enumerable(String)) : Array(String)
      have = installed.to_set
      wanted.each_with_object([] of String) do |name, acc|
        name = name.strip
        next if name.empty? || have.includes?(name) || acc.includes?(name)
        acc << name
      end
    end

    # True when only the base stub exists, i.e. the real pkg is not installed
    # and `Pkg.bootstrap!` has to run first.
    def self.bootstrap_needed?(binary : String = PKG_BINARY, stub : String = PKG_STUB) : Bool
      !File::Info.executable?(binary) && File.exists?(stub)
    end
  end

  # True when the real pkg is not installed but the base stub is.
  def self.bootstrap_needed? : Bool
    Ensure.bootstrap_needed?
  end

  # Installs the real pkg through the base stub (`/usr/sbin/pkg bootstrap -y`).
  # Does nothing and returns `false` if pkg is already installed. This is the
  # one place that runs an external binary: the stub is the only supported
  # way to fetch and verify the first pkg package.
  def self.bootstrap!(stub : String = PKG_STUB) : Bool
    return false unless bootstrap_needed?
    status = Process.run(stub, ["bootstrap", "-y"], input: Process::Redirect::Close,
      output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
    raise SystemError.new("pkg bootstrap failed (#{status.exit_code})") unless status.success?
    true
  end

  # Makes sure every package in *names* is installed and returns the names
  # that had to be installed (empty when everything was present).
  #
  # Bootstraps pkg first if only the base stub exists, then initializes
  # libpkg, refreshes the catalogs of the enabled repositories (*update*),
  # and installs the missing packages with their dependencies. *names* are
  # exact package names. *on_event* (optional) receives every libpkg event
  # (fetch progress, install begin/finish, errors) while it runs.
  #
  # Needs root. Note that a program linked against libpkg cannot start
  # before pkg is installed, so bootstrap from a helper process in that case.
  #
  # ```
  # FreeBSD::Pkg.ensure(["curl", "git"]) do |ev|
  #   puts ev.package.try(&.name) if ev.kind.install_begin?
  # end
  # ```
  def self.ensure(names : Array(String), update : Bool = true, &on_event : Event ->) : Array(String)
    ensure_impl(names, update, on_event)
  end

  # :ditto:
  def self.ensure(names : Array(String), update : Bool = true) : Array(String)
    ensure_impl(names, update, nil)
  end

  private def self.ensure_impl(names : Array(String), update : Bool, on_event : (Event ->)?) : Array(String)
    {% if flag?(:freebsd) %}
      bootstrap!
      installed = [] of String
      init do
        EventCallbacks.register(&on_event) if on_event
        Database.open(Database::Type::MaybeRemote) do |db|
          if update
            Repo.all.each { |repo| db.update_repo(repo) if repo.enabled? }
          end
          missing = Ensure.missing(names, names.select { |n| db.installed?(n) })
          next if missing.empty?
          db.with_advisory_lock do
            Jobs.install(db, missing, flags: JobFlags::WithDeps, match: MatchType::Exact) do |jobs|
              jobs.solve
              jobs.apply
            end
          end
          installed = missing
        end
      end
      installed
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
