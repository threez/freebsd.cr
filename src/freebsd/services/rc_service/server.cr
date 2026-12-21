require "./api"
require "../../rc"

module FreeBSD::Services::RcService
  # Matches service names against the allow-list: an exact name, or a pattern
  # with `*` for any run of letters, digits and `_.+-`. An empty list allows
  # nothing.
  module Allow
    def self.names?(list : Array(String), value : String) : Bool
      list.any? do |pattern|
        if pattern.includes?('*')
          source = pattern.split('*', remove_empty: false).map { |part| Regex.escape(part) }.join("[A-Za-z0-9_.+-]*")
          Regex.new("\\A#{source}\\z").matches?(value)
        else
          pattern == value
        end
      end
    end
  end

  # The handler of `Api`. It runs rc scripts, so it cannot be confined with
  # Capsicum (it needs `exec` and the file system); it is a root process whose
  # power is cut down by this configuration, which allows nothing by default:
  #
  # - *services*: the script names it may run, exact or with `*`.
  # - *actions*: the actions it may run, from `"status"`, `"start"`, `"stop"`,
  #   `"restart"`, `"reload"` (`running` is a `status`).
  # - *force*: allow `force: true` (the `one<action>` forms).
  # - *jail* / *root*: where the scripts run: inside a jail (`Jail::Handle`),
  #   or with a *root* path under chroot. A *root* other than `/` without a
  #   jail needs *trusted_root: true* (chroot does not confine a root process;
  #   the tree's scripts run as root on the host): `UntrustedRootError` at
  #   construction otherwise.
  # - *max_output*: bytes kept of each of a script's output streams.
  #
  # A `limit` rpc narrows the services of the handler further, never widens
  # them (`Privsep::Allow`): with a handler per connection (`Privsep::Daemon`)
  # it is the connection's limit.
  #
  # The client never gives a path, an action string or arguments: a name that
  # is on the list, one of the five actions, and a flag.
  class Server < Api::Handler
    ACTIONS            = %w[status start stop restart reload]
    DEFAULT_MAX_OUTPUT = 64 * 1024

    @limit = ::FreeBSD::Privsep::Allow(String).unrestricted

    def initialize(*, @services : Array(String) = [] of String, @actions : Array(String) = [] of String,
                   @force : Bool = false, @jail : ::FreeBSD::Jail::Handle? = nil, @root : String? = nil,
                   @trusted_root : Bool = false, @max_output : Int32 = DEFAULT_MAX_OUTPUT)
      @actions.each { |action| raise ArgumentError.new("unknown action #{action.inspect}") unless ACTIONS.includes?(action) }
      if (path = @root) && path != "/" && @jail.nil? && !@trusted_root
        raise ::FreeBSD::RC::UntrustedRootError.new("*", path)
      end
    end

    def status(name : String) : Outcome
      run(name, "status", false)
    end

    def start(name : String, force : Bool) : Outcome
      run(name, "start", force)
    end

    def stop(name : String, force : Bool) : Outcome
      run(name, "stop", force)
    end

    def restart(name : String, force : Bool) : Outcome
      run(name, "restart", force)
    end

    def reload(name : String, force : Bool) : Outcome
      run(name, "reload", force)
    end

    def limit(services : ::FreeBSD::Privsep::NameList) : Nil
      services.names.each do |name|
        raise Api::NotCapable.new(reason: "#{name.inspect} is not allowed by the configuration") unless Allow.names?(@services, name)
      end
      @limit.narrow!(services.names)
    rescue ex : ::FreeBSD::Privsep::NotCapableError
      raise Api::NotCapable.new(reason: ex.message || "limit")
    end

    def running(name : String) : Bool
      check!(name, "status")
      result = guarded { service(name).execute("onestatus") }
      case result.exit_status
      when 0 then true
      when 1 then false
      else        raise Api::Failed.new(reason: "onestatus exited with status #{result.exit_status}")
      end
    end

    private def run(name : String, action : String, force : Bool) : Outcome
      check!(name, action)
      raise Api::Denied.new(what: "force", name: name) if force && !@force
      result = guarded { service(name).execute(force ? "one#{action}" : action) }
      Outcome.new(result.exit_status, result.output, result.truncated?)
    end

    private def check!(name : String, action : String) : Nil
      raise Api::Denied.new(what: "action", name: action) unless @actions.includes?(action)
      raise Api::Denied.new(what: "service", name: name) unless Allow.names?(@services, name) && @limit.allows?(name)
    end

    private def service(name : String) : ::FreeBSD::RC::Service
      ::FreeBSD::RC::Service.new(name, @root, @jail, trusted_root: @trusted_root, max_output: @max_output)
    end

    private def guarded(& : -> T) : T forall T
      yield
    rescue ex : ::FreeBSD::RC::InvalidNameError
      raise Api::Invalid.new(reason: ex.message || "invalid name")
    rescue ex : ::FreeBSD::RC::NotFoundError
      raise Api::NotFound.new(service: ex.service)
    rescue ex : ::FreeBSD::RC::Error | ::FreeBSD::SafeFS::Error | IO::Error | File::Error
      raise Api::Failed.new(reason: ex.message || ex.class.name)
    end
  end
end
