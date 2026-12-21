module FreeBSD::RC
  # Somewhere an rc script can run besides the host and a chroot: today a
  # jail (`FreeBSD::Jail::Handle` includes this once `freebsd/jail` is
  # required; this module does not load jail itself). Needs the root of the
  # target as seen from the host and a way to run one command in it.
  module Target
    abstract def path : String
    abstract def run_script(command : String, args : Array(String), env : Hash(String, String),
                            output : IO, error : IO) : ::Process::Status
  end

  # An rc script, driven like service(8): the script in `/etc/rc.d` or the
  # `local_startup` directories (`/usr/local/etc/rc.d`) is run with the
  # action as its argument. Nothing about pids is re-implemented; the
  # script decides.
  #
  # With `jail:` (a `Target`, e.g. a `Jail::Handle`) the script runs inside that jail and
  # files are looked up under the jail's path; with `root:` alone it would
  # run under `chroot(8)`, which is *not* a confinement for a root process,
  # so running it raises `UntrustedRootError` unless *trusted_root* is true
  # (a tree whose scripts you would run on the host anyway). Reading
  # (`exists?`, `enabled?`) is never affected. Both need root. Scripts get
  # the environment `service` gives them (`PATH`, `HOME=/`, `TERM`).
  #
  # ```
  # cron = FreeBSD::RC::Service.new("cron")
  # cron.exists?              # => true
  # cron.enabled?             # => true  (cron_enable in rc.conf)
  # cron.running?             # => true  (onestatus: works when disabled too)
  # cron.restart(force: true) # onerestart
  # begin
  #   cron.stop
  # rescue ex : FreeBSD::RC::CommandError
  #   ex.exit_status
  #   ex.output
  # end
  # ```
  class Service
    # What a finished action printed and returned.
    struct Result
      getter exit_status : Int32
      getter output : String
      # True when the output was cut at the `max_output` of the service.
      getter? truncated : Bool

      def initialize(@exit_status : Int32, @output : String, @truncated : Bool = false)
      end

      def success? : Bool
        @exit_status == 0
      end
    end

    # Collects what a script prints, up to a limit (all of it without one).
    private class Capture < IO
      getter? truncated : Bool = false

      def initialize(@limit : Int32?)
        @buffer = IO::Memory.new
      end

      def write(slice : Bytes) : Nil
        limit = @limit
        if limit.nil?
          @buffer.write(slice)
          return
        end
        room = limit - @buffer.bytesize
        @buffer.write(slice[0, Math.min(room, slice.size)]) if room > 0
        @truncated = true if slice.size > room
      end

      def read(slice : Bytes) : NoReturn
        raise IO::Error.new("write only")
      end

      def to_s(io : IO) : Nil
        @buffer.to_s(io)
      end
    end

    PATH         = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"
    ACTION_RE    = /\A[A-Za-z][A-Za-z0-9_]*\z/
    SYSTEM_RCDIR = "/etc/rc.d"
    # Largest rc script read to find its `name=` and `rcvar=` (bytes).
    MAX_SCRIPT = 1024 * 1024

    getter name : String
    getter root : String
    getter jail : Target?
    # Whether scripts of a non-host `root:` may run under chroot on the host.
    getter? trusted_root : Bool
    # The most bytes of standard output and of standard error that are kept
    # (each); nil keeps everything. A script that prints more is not stopped,
    # its output is dropped after the limit (`Result#truncated?`).
    getter max_output : Int32?

    def initialize(@name : String, root : String? = nil, @jail : Target? = nil, *, @trusted_root : Bool = false,
                   @max_output : Int32? = nil)
      Conf.check_service(@name)
      @root = root || @jail.try(&.path) || "/"
    end

    # The path of the rc script inside the root (`/etc/rc.d/cron`), nil if
    # there is none.
    def script : String?
      rc_directories.each do |dir|
        path = File.join(dir, @name)
        return path if Conf.entry_kind(path, @root) == :file
      end
      nil
    end

    def exists? : Bool
      !script.nil?
    end

    # Whether the script's rcvar (by default `<name>_enable`) is YES in
    # rc.conf and rc.conf.d. A script without an rcvar counts as enabled,
    # as in rc.subr.
    def enabled? : Bool
      path = script || raise NotFoundError.new(@name)
      text = Conf.read_text(path, @root, MAX_SCRIPT) || raise NotFoundError.new(@name)
      script_name = literal(text, "name") || @name
      var = rcvar_of(text, script_name)
      return true unless var
      Conf.truthy?(Conf.lookup(var, @root, script_name))
    end

    # True when `onestatus` exits 0 (it does not matter whether the
    # service is enabled), false when it exits 1; any other status raises
    # `CommandError`.
    def running? : Bool
      result = execute("onestatus")
      case result.exit_status
      when 0 then true
      when 1 then false
      else        raise CommandError.new(@name, "onestatus", result.exit_status, result.output)
      end
    end

    {% for action in %w[start stop restart reload status] %}
      # Runs `{{ action.id }}` (or `one{{ action.id }}` with `force: true`,
      # which also works when the service is not enabled). Raises
      # `CommandError` on a non-zero exit status.
      def {{ action.id }}(force : Bool = false) : Result
        run!(force ? "one{{ action.id }}" : {{ action }})
      end

      # `{{ action.id }}(force: true)`.
      def one{{ action.id }} : Result
        {{ action.id }}(force: true)
      end
    {% end %}

    # Runs any action of the script (`"rcvar"`, `"configtest"`, …) and
    # raises `CommandError` unless it exits 0.
    def run!(action : String, args : Array(String) = [] of String) : Result
      result = execute(action, args)
      raise CommandError.new(@name, action, result.exit_status, result.output) unless result.success?
      result
    end

    # Runs any action and returns its result whatever the exit status.
    # Raises `NotFoundError` when there is no script.
    def execute(action : String, args : Array(String) = [] of String) : Result
      raise InvalidNameError.new("invalid rc action: #{action.inspect}") unless ACTION_RE.matches?(action)
      path = script || raise NotFoundError.new(@name)
      if @jail.nil? && @root != "/" && !@trusted_root
        raise UntrustedRootError.new(@name, @root)
      end
      argv = [action] + args
      stdout = Capture.new(@max_output)
      stderr = Capture.new(@max_output)
      env = {"PATH" => PATH, "HOME" => "/", "TERM" => ENV["TERM"]? || "dumb"}
      status = if jail = @jail
                 jail.run_script(path, argv, env, stdout, stderr)
               elsif @root == "/"
                 ::Process.run(path, argv, env: env, clear_env: true, output: stdout, error: stderr)
               else
                 ::Process.run("/usr/sbin/chroot", [@root, path] + argv, env: env, clear_env: true, output: stdout, error: stderr)
               end
      code = status.normal_exit? ? status.exit_code : 128 + (status.exit_signal?.try(&.value) || 0)
      Result.new(code, stdout.to_s + stderr.to_s, stdout.truncated? || stderr.truncated?)
    end

    # `/etc/rc.d` plus the `local_startup` directories.
    def rc_directories : Array(String)
      [SYSTEM_RCDIR] + Conf.local_dirs(Conf.load(@root))
    end

    # The value of a literal `key="value"` line of a script, nil when it
    # is missing or computed.
    private def literal(text : String, key : String) : String?
      match = text.match(/^#{key}=(?:"([^"$`]*)"|'([^']*)'|([A-Za-z0-9_.-]+))[ \t]*(?:#.*)?$/m)
      match.try { |found| found[1]? || found[2]? || found[3]? }
    end

    # The enabling variable: a literal `rcvar`, the argument of
    # `set_rcvar`, or `<name>_enable`; nil when the script has no rcvar.
    private def rcvar_of(text : String, script_name : String) : String?
      return unless text.matches?(/^[ \t]*rcvar=/m)
      if value = literal(text, "rcvar")
        return value.empty? ? nil : value
      end
      if match = text.match(/^[ \t]*rcvar=.*set_rcvar(?:_obsolete)?[ \t]+([A-Za-z_][A-Za-z0-9_]*)/m)
        return match[1]
      end
      Conf.rcvar(script_name)
    end
  end
end
