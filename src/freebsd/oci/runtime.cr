require "file_utils"
require "../atomic_file"
require "../privdrop"

module FreeBSD::OCI
  # An OCI-style container lifecycle on top of jails: `create`, `start`,
  # `kill`, `delete` and `state`, with the state of every container kept in
  # `<root>/<id>/state.json` so separate invocations (a CLI, podman calling a
  # runtime) see each other's work.
  #
  # ```
  # runtime = FreeBSD::OCI::Runtime.new("/var/run/my-oci")
  # state = runtime.create("web", "/bundles/web") # jail, mounts, devfs, rctl
  # state.warnings                                # what could not be applied
  # runtime.start("web")                          # runs process.args in the jail
  # runtime.kill("web", Signal::TERM)
  # runtime.wait_stopped("web", 5.seconds)
  # runtime.delete("web") # jail, mounts, rules, state
  # ```
  #
  # `create` makes a persistent jail (nothing runs in it), `start` runs the
  # configured process in it, a container is `stopped` once that process has
  # exited, and `delete` removes the jail, unmounts what `create` mounted and
  # drops the devfs ruleset and rctl rules it defined. Everything needs root
  # (jails, mounts); `start` needs the single-threaded runtime
  # (`-D without_mt`, see `Jail::Handle#spawn`).
  #
  # Operations on one id are serialised with a lock file, so concurrent
  # invocations are safe. The container id is the jail name.
  class Runtime
    DEFAULT_ROOT = "/var/run/freebsd-oci"
    ID_PATTERN   = /\A[A-Za-z0-9_][A-Za-z0-9_-]{0,62}\z/
    DEFAULT_PATH = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"

    getter root : String

    def initialize(@root : String = DEFAULT_ROOT)
    end

    # Creates container *id* from the bundle at *bundle* (a directory with
    # config.json and the root filesystem): the jail exists, its mounts are
    # in place, nothing is running yet. Returns the state (`created`).
    #
    # Raises `AlreadyExistsError`, `InvalidIdError`, `ParseError`,
    # `InvalidConfigError`, or the jail/mount errors of the system; on a
    # failure everything already set up is undone.
    def create(id : String, bundle : String | Path) : State
      validate_id!(id)
      bundle = File.expand_path(bundle.to_s)
      config = Config.from_file(File.join(bundle, "config.json"))
      conversion = OCI.convert(config, id, bundle)
      Dir.mkdir_p(@root, 0o700)
      locked(id) do
        raise AlreadyExistsError.new(id) if Dir.exists?(state_dir(id))
        Dir.mkdir(state_dir(id), 0o700)
        state = State.new(config.oci_version, id, Status::Creating, bundle, id, config.annotations)
        state.created = Time.utc.to_rfc3339
        state.warnings = conversion.warnings.map(&.to_s)
        begin
          spec = conversion.spec
          prepare_mountpoints(conversion.root, spec)
          resolve_parent(conversion)
          state.mounts = spec.host_mounts.map(&.path)
          state.rctl = !spec.limits.empty?
          handle = spec.create
          state.jid = handle.jid
          state.devfs_ruleset = spec.devfs_rules_number
          state.status = Status::Created
          save(state)
        rescue ex
          state.devfs_ruleset ||= conversion.spec.devfs_rules_number
          teardown(state) rescue nil
          FileUtils.rm_rf(state_dir(id))
          raise ex
        end
        state
      end
    end

    # Runs the container's process in its jail. The container must be
    # `created`. Standard streams are inherited unless given; the process
    # keeps running after this call (and after this process exits).
    # Returns the state (`running`).
    def start(id : String, *, input : Jail::Process::Stdio = ::Process::Redirect::Inherit,
              output : Jail::Process::Stdio = ::Process::Redirect::Inherit,
              error : Jail::Process::Stdio = ::Process::Redirect::Inherit) : State
      locked(id) do
        state = refreshed(load(id))
        raise StatusError.new(id, state.status.label, "created") unless state.status.created?
        config = Config.from_file(File.join(state.bundle, "config.json"))
        plan = OCI.convert(config, id, state.bundle).process ||
               raise InvalidConfigError.new("config has no process to start")
        handle = Jail.find(state.jail) || raise NotFoundError.new(id)
        state.pid = launch(handle, plan, input, output, error)
        state.status = Status::Running
        save(state)
        state
      end
    end

    # Sends *signal* (a `Signal`, a number, or a name such as `"TERM"` /
    # `"SIGTERM"`) to the container's process; with `all: true` to every
    # process in its jail. The container must be `running`.
    def kill(id : String, signal : Signal | Int32 | String = Signal::TERM, *, all : Bool = false) : Nil
      number = Runtime.signal_number(signal)
      locked(id) do
        state = refreshed(load(id))
        raise StatusError.new(id, state.status.label, "running") unless state.status.running?
        if all
          Jail.find(state.jail).try &.processes.each { |process| LibC.kill(process.pid, number) }
        elsif LibC.kill(state.pid, number) != 0 && !Errno.value.esrch?
          raise Error.new("kill #{state.pid}: #{Errno.value.message}")
        end
      end
    end

    # Removes a `created` or `stopped` container: the jail (and with
    # `force`, a running process in it), its mounts, devfs ruleset, rctl
    # rules and state. Raises `StatusError` for a running container
    # without `force`. If a step fails the others are still done, the
    # state is kept and the first error is raised: call `delete` again.
    def delete(id : String, *, force : Bool = false) : Nil
      locked(id) do
        state = refreshed(load(id))
        if state.status.running? && !force
          raise StatusError.new(id, state.status.label, "created or stopped (or force)")
        end
        teardown(state)
        FileUtils.rm_rf(state_dir(id))
        File.delete?(lock_path(id))
      end
    end

    # The container's state; a `running` container whose process has exited
    # is reported (and recorded) as `stopped`.
    def state(id : String) : State
      locked(id) { refreshed(load(id)) }
    end

    # All containers, by id.
    def list : Array(State)
      return [] of State unless Dir.exists?(@root)
      Dir.children(@root).sort!.compact_map do |entry|
        next unless ID_PATTERN.matches?(entry) && File.exists?(state_path(entry))
        state(entry) rescue nil
      end
    end

    # Waits until the container has stopped; false after *timeout*.
    def wait_stopped(id : String, timeout : Time::Span = 30.seconds) : Bool
      deadline = Time.instant + timeout
      loop do
        return true if state(id).status.stopped?
        return false if Time.instant >= deadline
        sleep 50.milliseconds
      end
    end

    # The number of *signal* (see `#kill`).
    def self.signal_number(signal : Signal | Int32 | String) : Int32
      case signal
      in Signal then signal.value
      in Int32  then signal
      in String
        text = signal.strip
        return text.to_i if text.to_i?
        name = text.upcase.lchop("SIG")
        Signal.parse?(name).try(&.value) || raise ArgumentError.new("unknown signal #{signal.inspect}")
      end
    end

    # --- internals ----------------------------------------------------------

    private def validate_id!(id : String) : Nil
      if !ID_PATTERN.matches?(id) || id.to_i?
        raise InvalidIdError.new(id, "invalid container id #{id.inspect}: use letters, digits, '_' and '-' (not only digits)")
      end
    end

    private def state_dir(id : String) : String
      validate_id!(id)
      File.join(@root, id)
    end

    private def state_path(id : String) : String
      File.join(state_dir(id), "state.json")
    end

    private def lock_path(id : String) : String
      File.join(@root, "#{id}.lock")
    end

    private def locked(id : String, & : -> T) : T forall T
      validate_id!(id)
      Dir.mkdir_p(@root, 0o700)
      File.open(lock_path(id), "w", 0o600) do |file|
        file.flock_exclusive do
          yield
        end
      end
    end

    private def load(id : String) : State
      path = state_path(id)
      raise NotFoundError.new(id) unless File.exists?(path)
      State.from_json(File.read(path))
    rescue ex : JSON::ParseException | JSON::SerializableError
      raise Error.new("corrupt state of container #{id.inspect}: #{ex.message}")
    end

    private def save(state : State) : Nil
      AtomicFile.write_if_changed(state_path(state.id), state.to_pretty_json, 0o600)
    end

    # Notices that a running container's process is gone.
    private def refreshed(state : State) : State
      if state.status.running? && !alive?(state)
        state.status = Status::Stopped
        save(state)
      end
      state
    end

    private def alive?(state : State) : Bool
      return false unless handle = Jail.find(state.jail)
      return false unless state.pid > 0
      # A child of ours that has exited is a zombie until reaped.
      reaped = LibC.waitpid(state.pid, out _status, LibC::WNOHANG)
      return false if reaped == state.pid
      if LibC.kill(state.pid, 0) != 0 && !Errno.value.eperm?
        return false
      end
      processes = handle.processes rescue nil
      processes.nil? || processes.any? { |process| process.pid == state.pid }
    end

    private def resolve_parent(conversion : Conversion) : Nil
      return unless name = conversion.parent
      parent = Jail.find(name) || raise InvalidConfigError.new("parent jail #{name.inspect} does not exist")
      conversion.spec.param("parent", parent.jid)
    end

    # Creates the mount points below the root (directories, or an empty
    # file for a file bind mount), refusing symlinks on the way so a
    # container cannot make the host mount outside its root.
    private def prepare_mountpoints(root : String, spec : Jail::Spec) : Nil
      raise InvalidConfigError.new("root #{root} is not a directory") unless Dir.exists?(root)
      spec.mounts.each do |mount|
        file = mount.type == "nullfs" && (mount.from.try { |from| File.file?(from) } || false)
        current = root
        parts = mount.path.split('/', remove_empty: true)
        parts.each_with_index do |part, index|
          current = File.join(current, part)
          prepare_component(current, mount.path, file && index == parts.size - 1)
        end
      end
    end

    private def prepare_component(path : String, destination : String, file : Bool) : Nil
      info = File.info?(path, follow_symlinks: false)
      if info.nil?
        file ? File.touch(path) : Dir.mkdir(path, 0o755)
      elsif info.symlink?
        raise InvalidConfigError.new("mount destination #{destination} passes through a symlink (#{path})")
      elsif file != info.file? || (!file && !info.directory?)
        raise InvalidConfigError.new("mount destination #{destination} exists and is not a #{file ? "file" : "directory"}")
      end
    end

    private def launch(handle : Jail::Handle, plan : ProcessPlan, input, output, error) : Int32
      if plan.root?
        process = handle.spawn(plan.args[0], plan.args[1..], env: plan.env, clear_env: true,
          chdir: plan.cwd, input: input, output: output, error: error, daemon: true)
        pid = process.pid.to_i32
        process.close
        pid
      else
        descriptor = handle.fork(chdir: plan.cwd, daemon: true) { exec_as_user(plan) }
        pid = descriptor.pid.to_i32
        descriptor.close
        pid
      end
    end

    # Runs in the forked child inside the jail: drops to the configured
    # user, then execs. Only returns (with an exit code) when that failed.
    private def exec_as_user(plan : ProcessPlan) : Int32
      plan.umask.try { |mask| LibC.umask(mask.to_u16) }
      Privdrop.setgroups(plan.additional_gids)
      Privdrop.setgid(plan.gid)
      Privdrop.setuid(plan.uid)
      command = Runtime.resolve_command(plan.args[0], plan.env["PATH"]? || DEFAULT_PATH)
      ::Process.exec(command, plan.args[1..], env: plan.env, clear_env: true)
    rescue ex
      STDERR.puts "oci: #{plan.args[0]}: #{ex.message}"
      127
    end

    # :nodoc:
    def self.resolve_command(command : String, path : String) : String
      return command if command.includes?('/')
      path.split(':').each do |dir|
        candidate = File.join(dir.empty? ? "." : dir, command)
        return candidate if File.file?(candidate) && File.executable?(candidate)
      end
      raise File::NotFoundError.new("command not found", file: command)
    end

    # Undoes `create`: jail, mounts, devfs ruleset, rctl rules. Every step
    # is tried; the first failure is raised at the end.
    private def teardown(state : State) : Nil
      failures = [] of Exception
      attempt(failures) { Jail.find(state.jail).try &.remove }
      state.mounts.reverse_each do |path|
        attempt(failures) { Mount.unmount(path, busy_timeout: 3.seconds) if Mount.mounted?(path) }
      end
      state.devfs_ruleset.try do |number|
        attempt(failures) { Devfs.ruleset(number).clear }
      end
      attempt(failures) { Rctl.remove(Rctl.jail(state.jail)) } if state.rctl?
      failures.first?.try { |ex| raise ex }
    end

    private def attempt(failures : Array(Exception), & : ->) : Nil
      yield
    rescue ex
      failures << ex
    end
  end
end
