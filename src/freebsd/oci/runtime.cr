require "../atomic_file"
require "../safe_fs"
require "../privdrop"

module FreeBSD::OCI
  lib LibOCIRuntime
    fun geteuid : UInt32
  end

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
  #
  # **A config.json is untrusted input.** `policy` (default `Policy.default`)
  # decides which host privileges it may ask for: a root or bind sources
  # outside the bundle, `allow.*` permissions, unfiltered devfs, host
  # interfaces. See `Policy`; grant what you need explicitly, or
  # `Policy.trusted` for configs you wrote yourself.
  #
  # The state root must be a real directory owned by the user running the
  # runtime (or root) that is not writable by group or others; it is created
  # 0700. Otherwise every operation raises `Error`.
  class Runtime
    DEFAULT_ROOT = "/var/run/freebsd-oci"
    ID_PATTERN   = /\A[A-Za-z0-9_][A-Za-z0-9_-]{0,62}\z/
    DEFAULT_PATH = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"
    # The largest state.json that is read.
    MAX_STATE_SIZE = 1024 * 1024

    getter root : String
    getter policy : Policy

    def initialize(@root : String = DEFAULT_ROOT, @policy : Policy = Policy.default)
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
      conversion = OCI.convert(config, id, bundle, @policy)
      prepare_root
      locked(id) do
        if File.info?(state_dir(id), follow_symlinks: false) || Jail.find(id)
          raise AlreadyExistsError.new(id)
        end
        Dir.mkdir(state_dir(id), 0o700)
        state = State.new(config.oci_version, id, Status::Creating, bundle, id, config.annotations)
        state.created = Time.utc.to_rfc3339
        state.warnings = conversion.warnings.map(&.to_s)
        # Only a jail this call created is ever removed on failure: whatever
        # else carries the name (checked above, but not locked against other
        # tools) belongs to someone else.
        created = false
        root_fd = -1
        begin
          spec = conversion.spec
          root_fd = Runtime.open_root(conversion.root)
          guard = Runtime.prepare_mountpoints(root_fd, conversion.root, spec)
          spec.before_mount { |host_path| guard.call(host_path) }
          resolve_parent(conversion)
          state.mounts = spec.host_mounts.map(&.path)
          state.rctl = !spec.limits.empty?
          handle = spec.create
          created = true
          state.jid = handle.jid
          state.devfs_ruleset = spec.devfs_rules_number
          state.status = Status::Created
          save(state)
        rescue ex
          # `Spec#create` undoes its own mounts, ruleset and rctl rules when it
          # fails; only a jail that exists by now needs the full teardown.
          if created
            state.devfs_ruleset ||= conversion.spec.devfs_rules_number
            teardown(state) rescue nil
          end
          SafeFS.remove_tree(@root, id) rescue nil
          raise ex
        ensure
          LibC.close(root_fd) if root_fd >= 0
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
        plan = OCI.convert(config, id, state.bundle, @policy).process ||
               raise InvalidConfigError.new("config has no process to start")
        handle = Jail.find(state.jail) || raise NotFoundError.new(id)
        if state.jid != 0 && handle.jid != state.jid
          raise Error.new("jail #{state.jail.inspect} is not the one created for container #{id} (jid #{handle.jid}, expected #{state.jid})")
        end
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
        SafeFS.remove_tree(@root, id)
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

    # Creates the state root (0700) and refuses one that others can write
    # to: they could plant a symlink for a lock file or replace state.json,
    # whose `mounts` and `jail` are acted on as root.
    private def prepare_root : Nil
      Dir.mkdir_p(@root, 0o700) unless File.info?(@root, follow_symlinks: false)
      fd = begin
        SafeFS.open_dir(@root, nofollow: true)
      rescue ex : SafeFS::Error
        raise Error.new("state root #{@root} is not usable: #{ex.message}")
      end
      begin
        stat = uninitialized LibC::Stat
        raise Error.new("cannot stat state root #{@root}") if LibC.fstat(fd, pointerof(stat)) != 0
        Runtime.check_root_stat!(@root, stat.st_uid, stat.st_mode.to_i, LibOCIRuntime.geteuid)
      ensure
        LibC.close(fd)
      end
    end

    # :nodoc:
    def self.check_root_stat!(root : String, owner : Int, mode : Int, euid : Int) : Nil
      unless owner == euid || owner == 0
        raise Error.new("state root #{root} is owned by uid #{owner}, not by uid #{euid} or root")
      end
      if (mode & 0o022) != 0
        raise Error.new("state root #{root} is writable by group or others (mode #{(mode & 0o7777).to_s(8)})")
      end
    end

    private def locked(id : String, & : -> T) : T forall T
      validate_id!(id)
      prepare_root
      # No O_TRUNC, no following of a symlink planted in the state root.
      fd = LibC.open(lock_path(id), LibC::O_RDWR | LibC::O_CREAT | SafeFS::O_NOFOLLOW | SafeFS::O_CLOEXEC, 0o600)
      raise Error.new("cannot open lock #{lock_path(id)}: #{Errno.value.message}") if fd < 0
      file = IO::FileDescriptor.new(fd)
      begin
        file.flock_exclusive do
          yield
        end
      ensure
        file.close
      end
    end

    private def load(id : String) : State
      path = state_path(id)
      text = begin
        SafeFS.read_file(nil, path, max: MAX_STATE_SIZE)
      rescue ex : SafeFS::Error
        raise NotFoundError.new(id) if ex.errno.try(&.enoent?)
        raise Error.new("cannot read state of container #{id.inspect}: #{ex.message}")
      end
      raise NotFoundError.new(id) unless text
      state = State.from_json(text)
      Runtime.check_state!(state, id)
      state
    rescue ex : JSON::ParseException | JSON::SerializableError
      raise Error.new("corrupt state of container #{id.inspect}: #{ex.message}")
    end

    # state.json is acted on as root (unmount, jail removal): refuse one that
    # does not belong to *id* or names relative or `..` mount paths.
    # :nodoc:
    def self.check_state!(state : State, id : String) : Nil
      unless state.id == id && state.jail == id
        raise Error.new("corrupt state of container #{id.inspect}: id #{state.id.inspect} / jail #{state.jail.inspect}")
      end
      state.mounts.each do |path|
        if !path.starts_with?('/') || path.byte_index(0_u8) || path.split('/').includes?("..")
          raise Error.new("corrupt state of container #{id.inspect}: bad mount path #{path.inspect}")
        end
      end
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

    # Whether the container's process is still there. Fails closed: when the
    # jail's process list cannot be read the answer is unknown and `Error` is
    # raised, never "alive" (a recycled pid would then be signalled).
    private def alive?(state : State) : Bool
      return false unless handle = Jail.find(state.jail)
      return false unless state.pid > 0
      # A child of ours that has exited is a zombie until reaped.
      reaped = LibC.waitpid(state.pid, out _status, LibC::WNOHANG)
      return false if reaped == state.pid
      if LibC.kill(state.pid, 0) != 0 && !Errno.value.eperm?
        return false
      end
      processes = begin
        handle.processes
      rescue ex
        raise Error.new("cannot tell whether container #{state.id.inspect} is running: #{ex.message}")
      end
      Runtime.pid_in?(processes.map(&.pid), state.pid)
    end

    # :nodoc:
    def self.pid_in?(pids : Enumerable(Int), pid : Int) : Bool
      pids.any? { |candidate| candidate == pid }
    end

    private def resolve_parent(conversion : Conversion) : Nil
      return unless name = conversion.parent
      parent = Jail.find(name) || raise InvalidConfigError.new("parent jail #{name.inspect} does not exist")
      conversion.spec.param("parent", parent.jid)
    end

    # Opens the container root for walking: a real directory, not a symlink.
    # :nodoc:
    def self.open_root(root : String) : Int32
      SafeFS.open_dir(root, nofollow: true)
    rescue ex : SafeFS::Error
      raise InvalidConfigError.new("root #{root} is not a directory (or is a symlink): #{ex.message}")
    end

    # Creates the mount points below the root (directories, or an empty file
    # for a file bind mount) with `SafeFS`: every component is opened with
    # `openat(2)` from the root's descriptor without following symlinks, so a
    # symlink anywhere on the way is refused and cannot be swapped in between
    # the check and the creation. Returns the guard to run right before each
    # mount (see `Jail::Spec#before_mount`): it walks the destination again in
    # the tree as it is by then, with the mounts made so far in it (a nested
    # destination below a bind mount is checked in the mounted volume, not in
    # the underlay), and creates what is missing.
    # :nodoc:
    def self.prepare_mountpoints(root_fd : Int32, root : String, spec : Jail::Spec) : Proc(String, Nil)
      kinds = {} of String => {Array(String), Bool, String}
      spec.mounts.each do |mount|
        file = mount.type == "nullfs" && (mount.from.try { |from| File.file?(from) } || false)
        parts = begin
          SafeFS.components(mount.path)
        rescue ex : SafeFS::PathError
          raise InvalidConfigError.new("mount destination #{mount.path.inspect}: #{ex.message}")
        end
        host = Path[root].join(mount.path.lchop('/')).to_s
        kinds[host] = {parts, file, mount.path}
        ensure_mountpoint(root_fd, parts, file, mount.path)
      end
      ->(host_path : String) do
        entry = kinds[host_path]?
        ensure_mountpoint(root_fd, entry[0], entry[1], entry[2]) if entry
        nil
      end
    end

    # :nodoc:
    def self.ensure_mountpoint(root_fd : Int32, parts : Array(String), file : Bool, destination : String) : Nil
      return if parts.empty?
      if file
        dir = SafeFS.walk(root_fd, parts[0...-1], create: true)
        begin
          name = parts.last
          if existing = SafeFS.lstat(dir, name)
            raise InvalidConfigError.new("mount destination #{destination} exists and is not a file") unless SafeFS.regular?(existing)
          else
            fd = SafeFS::LibSafeFS.openat(dir, name, SafeFS::O_WRONLY | SafeFS::O_CREAT | SafeFS::O_EXCL | SafeFS::O_NOFOLLOW | SafeFS::O_CLOEXEC, 0o644)
            raise InvalidConfigError.new("cannot create mount point #{destination}: #{Errno.value.message}") if fd < 0
            LibC.close(fd)
          end
        ensure
          LibC.close(dir)
        end
      else
        LibC.close(SafeFS.walk(root_fd, parts, create: true))
      end
    rescue ex : SafeFS::Error
      raise InvalidConfigError.new("mount destination #{destination} cannot be used (#{ex.message})")
    end

    private def launch(handle : Jail::Handle, plan : ProcessPlan, input, output, error) : Int32
      if plan.root?
        # An empty group list: the host's supplementary groups are not kept.
        process = handle.spawn(plan.args[0], plan.args[1..], env: plan.env, clear_env: true,
          chdir: plan.cwd, input: input, output: output, error: error, daemon: true,
          groups: [] of UInt32)
        pid = process.pid.to_i32
        process.close
        pid
      else
        descriptor = handle.fork(chdir: plan.cwd, daemon: true) { exec_as_user(plan, input, output, error) }
        pid = descriptor.pid.to_i32
        descriptor.close
        pid
      end
    end

    # Runs in the forked child inside the jail: connects the standard streams
    # as asked, drops to the configured user, then execs. Only returns (with
    # an exit code) when that failed.
    private def exec_as_user(plan : ProcessPlan, input, output, error) : Int32
      Runtime.redirect_stdio({input, 0}, {output, 1}, {error, 2})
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

    # Child side of `start`: `Close` becomes /dev/null (inside the jail), a
    # file descriptor is dup'd onto the stream, `Inherit` leaves it. Pipes
    # and arbitrary IOs have no meaning here, `start` does not return the
    # container's streams.
    # :nodoc:
    def self.redirect_stdio(*streams : {Jail::Process::Stdio, Int32}) : Nil
      streams.each do |(spec, target)|
        case spec
        when ::Process::Redirect::Close
          fd = LibC.open(File::NULL, target == 0 ? LibC::O_RDONLY : LibC::O_WRONLY)
          raise IO::Error.new("cannot open #{File::NULL}: #{Errno.value.message}") if fd < 0
          if fd != target
            LibC.dup2(fd, target)
            LibC.close(fd)
          end
        when IO::FileDescriptor
          LibC.dup2(spec.fd, target) if spec.fd != target
        end
      end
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
    # is tried; the first failure is raised at the end. A jail that carries
    # the container's name but is not the one that was created (its jid
    # differs from the recorded one, or none was ever created) belongs to
    # someone else: it is left alone, and so are its rctl rules.
    private def teardown(state : State) : Nil
      failures = [] of Exception
      handle = Jail.find(state.jail)
      foreign = !handle.nil? && handle.jid != state.jid
      attempt(failures) { handle.remove } if handle && !foreign
      state.mounts.reverse_each do |path|
        attempt(failures) { Mount.unmount(path, busy_timeout: 3.seconds) if Mount.mounted?(path) }
      end
      state.devfs_ruleset.try do |number|
        attempt(failures) { Devfs.ruleset(number).clear }
      end
      attempt(failures) { Rctl.remove(Rctl.jail(state.jail)) } if state.rctl? && !foreign
      failures.first?.try { |ex| raise ex }
    end

    private def attempt(failures : Array(Exception), & : ->) : Nil
      yield
    rescue ex
      failures << ex
    end
  end
end
