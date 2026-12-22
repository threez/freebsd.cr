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

  # Environment variables that `bootstrap!` still hands to the stub (the rest
  # of the environment is dropped): the proxy settings of fetch(3).
  BOOTSTRAP_ENV_PASSTHROUGH = ["HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "ftp_proxy", "no_proxy"]

  # Installs the real pkg through the base stub (`/usr/sbin/pkg bootstrap -y`).
  # Does nothing and returns `false` if pkg is already installed. This is the
  # one place that runs an external binary: the stub is the only supported
  # way to fetch and verify the first pkg package.
  #
  # The stub runs with a cleared environment (a fixed `PATH`, plus the proxy
  # variables in *env_passthrough*): pkg.conf(5) options such as `REPOS_DIR`,
  # `PKG_DBDIR` or `SSL_NO_VERIFY_PEER` can be set through environment
  # variables of the same name, which would let the caller's environment
  # redirect a root bootstrap to another repository or disable TLS checks.
  def self.bootstrap!(stub : String = PKG_STUB, env_passthrough : Array(String) = BOOTSTRAP_ENV_PASSTHROUGH) : Bool
    return false unless bootstrap_needed?
    env = {"PATH" => "/sbin:/bin:/usr/sbin:/usr/bin"}
    env_passthrough.each { |name| ENV[name]?.try { |value| env[name] = value } }
    status = Process.run(stub, ["bootstrap", "-y"], env: env, clear_env: true, input: Process::Redirect::Close,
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
  # The environment is sanitised by default (`sanitize_env: false` opts out,
  # *env_passthrough* names variables to keep): see `Pkg.init`.
  #
  # Needs root. Note that a program linked against libpkg cannot start
  # before pkg is installed, so bootstrap from a helper process in that case.
  #
  # ```
  # FreeBSD::Pkg.ensure(["curl", "git"]) do |ev|
  #   puts ev.package.try(&.name) if ev.kind.install_begin?
  # end
  # ```
  def self.ensure(names : Array(String), update : Bool = true,
                  sanitize_env : Bool = true, env_passthrough : Array(String) = [] of String,
                  &on_event : Event ->) : Array(String)
    ensure_impl(names, update, on_event, sanitize_env, env_passthrough)
  end

  # :ditto:
  def self.ensure(names : Array(String), update : Bool = true,
                  sanitize_env : Bool = true, env_passthrough : Array(String) = [] of String) : Array(String)
    ensure_impl(names, update, nil, sanitize_env, env_passthrough)
  end

  private def self.ensure_impl(names : Array(String), update : Bool, on_event : (Event ->)?,
                               sanitize_env : Bool, env_passthrough : Array(String)) : Array(String)
    {% if flag?(:freebsd) %}
      bootstrap!
      installed = [] of String
      init(sanitize_env: sanitize_env, env_passthrough: env_passthrough) do
        EventCallbacks.register(&on_event) if on_event
        # Before the database is opened: libpkg aborts when a catalog is
        # refreshed while a remote database is open.
        Repo.all.each { |repo| Database.update_repo(repo) if repo.enabled? } if update
        Database.open(Database::Type::MaybeRemote) do |db|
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
