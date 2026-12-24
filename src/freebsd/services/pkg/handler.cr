require "../../privdrop"
require "./policy"
require "./backend"

module FreeBSD::Services::Pkg
  # The package service: `ensure`, `installed` and `update_catalog` for the
  # packages and repositories of a `Policy`. It wraps `FreeBSD::Pkg.ensure`
  # (sanitised environment, advisory lock, solver) through a `Backend`.
  #
  # Runs as a root process without `cap_enter`: pkg runs package scripts
  # (fork/exec), fetches from the network and opens paths it only learns
  # while it works. A jail or chroot *target* confines what a package
  # install can reach: the server enters it once (`enter_target!`, before
  # serving) and refuses every request until then.
  #
  # ```
  # policy = FreeBSD::Services::Pkg::Policy.new(names: ["curl", "git", "py3*"],
  #   repositories: ["FreeBSD"], max_packages: 8, operations: Policy::ALL_OPERATIONS)
  # server = FreeBSD::Services::Pkg::Server.new(policy)
  # ```
  class Server < Api::Handler
    getter policy : Policy

    # *update* refreshes the catalogs on every `ensure`.
    def initialize(@policy : Policy = Policy.new, @backend : Backend = LibpkgBackend.new, @update : Bool = true)
      @lock = Mutex.new # libpkg is one process-wide state; one request at a time
      @entered = !@policy.target.set?
    end

    # True once the configured jail or chroot was entered (or none is set).
    def target_entered? : Bool
      @entered
    end

    # Enters the jail (`Jail.enter`, needs `require "freebsd/jail"`) or chroot (`Privdrop.chroot`) of the
    # policy's target. Irreversible; do it once, before serving. Does
    # nothing when no target is configured.
    def enter_target! : Nil
      return if @entered
      target = @policy.target
      if jail = target.jail
        {% if parse_type("FreeBSD::Jail").resolve? %}
          ::FreeBSD::Jail.enter(jail)
        {% else %}
          raise ArgumentError.new("pkg target jail #{jail.inspect}: add require \"freebsd/jail\"")
        {% end %}
      elsif path = target.chroot
        ::FreeBSD::Privdrop.chroot(path)
      end
      @entered = true
    end

    def ensure_installed(names : Array(String)) : Array(String)
      @policy.allow!(Policy::Op::Ensure)
      list = @policy.names!(names)
      ready!
      @lock.synchronize do
        guarded("ensure") do
          @policy.repositories!(@backend.enabled_repositories)
          @policy.signatures!(@backend.unsigned_repositories)
          @backend.ensure(list, @update) { |step| relay(step) }
        end
      end
    end

    def installed(names : Array(String)) : Array(String)
      @policy.allow!(Policy::Op::Installed)
      list = @policy.names!(names)
      ready!
      @lock.synchronize do
        guarded("installed") { @backend.installed(list) }
      end
    end

    def explicit : Array(String)
      @policy.allow!(Policy::Op::Explicit)
      ready!
      @lock.synchronize do
        guarded("explicit") { @backend.explicit }
      end
    end

    def remove(names : Array(String)) : Array(String)
      @policy.allow!(Policy::Op::Remove)
      list = @policy.names!(names)
      ready!
      @lock.synchronize do
        guarded("remove") { @backend.remove(list) { |step| relay(step) } }
      end
    end

    def autoremove : Array(String)
      @policy.allow!(Policy::Op::Autoremove)
      ready!
      @lock.synchronize do
        guarded("autoremove") { @backend.autoremove { |step| relay(step) } }
      end
    end

    def install_url(url : String, sha256 : String) : String
      @policy.allow!(Policy::Op::InstallUrl)
      digest = @policy.url!(url, sha256)
      ready!
      @lock.synchronize do
        guarded("install_url") do
          @policy.repositories!(@backend.enabled_repositories)
          @policy.signatures!(@backend.unsigned_repositories)
          @backend.install_url(url, digest, @policy.max_url_bytes, ->(name : String) { @policy.name_allowed?(name) }) { |step| relay(step) }
        end
      end
    end

    def update_catalog : Nil
      @policy.allow!(Policy::Op::UpdateCatalog)
      ready!
      @lock.synchronize do
        guarded("update_catalog") do
          @policy.repositories!(@backend.enabled_repositories)
          @policy.signatures!(@backend.unsigned_repositories)
          @backend.update_catalog { |step| relay(step) }
        end
      end
      nil
    end

    private def ready! : Nil
      raise Api::Denied.new(reason: "target") unless @entered
    end

    private def relay(step : Progress) : Nil
      emit_progress(step.kind, step.package, step.current, step.total)
    end

    private def guarded(operation : String, &)
      yield
    rescue ex : ::FreeBSD::Release::DownloadError
      STDERR.puts "pkg service: #{operation}: download failed (#{ex.status || 0})"
      raise Api::Failed.new(operation: operation)
    rescue ex : ::FreeBSD::Release::Error
      STDERR.puts "pkg service: #{operation}: #{ex.class}"
      raise Api::Failed.new(operation: operation)
    rescue ex : ::FreeBSD::Pkg::Error
      STDERR.puts "pkg service: #{operation}: #{ex.class}: #{ex.message}"
      raise Api::Failed.new(operation: operation)
    end
  end
end
