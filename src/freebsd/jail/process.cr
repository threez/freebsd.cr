require "../capsicum"

module FreeBSD::Jail
  # A command started inside a jail by `Handle#spawn`. It is controlled
  # through a Capsicum process descriptor (`#descriptor`), so it can be
  # waited for and signalled even from capability mode. The jailed process
  # is not a regular child: use `#wait`, not `::Process.wait`.
  #
  # Closing it (or letting it be garbage collected) SIGKILLs the command if
  # it is still running, unless it was spawned with `daemon: true`.
  class Process
    # How a standard stream of the jailed command is connected: inherit,
    # close, a pipe (`Process::Redirect::Pipe`, read via `#output` …), an
    # existing file descriptor, or any `IO` (copied in a fiber).
    alias Stdio = ::Process::Redirect | IO

    getter descriptor : Capsicum::ProcessDescriptor
    getter input : IO::FileDescriptor?
    getter output : IO::FileDescriptor?
    getter error : IO::FileDescriptor?

    @copiers = [] of Channel(Nil)
    @status : ::Process::Status?

    # :nodoc:
    def initialize(@descriptor, @input, @output, @error, @copiers)
    end

    # pid of the jailed command (as seen from the host).
    def pid : Int64
      @descriptor.pid
    end

    # Waits for the command to exit and for all `IO` copies to finish.
    def wait : ::Process::Status
      if status = @status
        return status
      end
      status = @descriptor.wait || raise Error.new("pdwait", "process descriptor wait returned no status")
      @copiers.each(&.receive)
      @copiers.clear
      close_pipes
      @status = status
    end

    # True once `#wait` returned.
    def terminated? : Bool
      !@status.nil?
    end

    # Sends `signal` to the command (`pdkill(2)`).
    def kill(signal : Signal = Signal::TERM) : Nil
      @descriptor.kill(signal)
    end

    # Closes the pipes and the process descriptor (SIGKILLs the command if
    # it is still running and was not spawned with `daemon: true`).
    def close : Nil
      close_pipes
      @descriptor.close
    end

    private def close_pipes : Nil
      {@input, @output, @error}.each { |io| io.try &.close }
    end
  end

  {% if flag?(:freebsd) %}
    # :nodoc:
    #
    # The child side of `spawn` / `fork`. Everything it needs is prepared in
    # the parent; failures are reported to the parent through a close-on-exec
    # pipe as {op, errno} so `spawn` can raise a proper exception. The pipe
    # reaches EOF without data when `exec` succeeds (or, for `fork`, once the
    # jail is entered).
    module Launcher
      OP_ATTACH = 1
      OP_CHDIR  = 2
      OP_DUP2   = 3
      OP_EXEC   = 4

      # Forks via pdfork; the child enters jail `jid`, applies `setup`
      # (stdio, chdir) and runs `block`. Returns the descriptor once the
      # child either signalled success (EOF) or raises the reported error.
      def self.launch(jid : Int32, desc_fd : Int32?, daemon : Bool, chdir : String?,
                      stdio : Array({Int32, Int32}), close_fds : Array(Int32),
                      exec : Bool, & : Int32 -> Int32) : Capsicum::ProcessDescriptor
        reader, writer = IO.pipe(read_blocking: false, write_blocking: true)
        begin
          pd = Capsicum.pdfork(daemon: daemon, cloexec: true) do
            reader.close
            report = writer.fd
            fail = ->(op : Int32) { report_failure(report, op) }

            attached = desc_fd ? LibJail.jail_attach_jd(desc_fd) : LibJail.jail_attach(jid)
            fail.call(OP_ATTACH) if attached != 0
            if dir = chdir
              fail.call(OP_CHDIR) if LibC.chdir(dir) != 0
            end
            stdio.each do |(from, to)|
              if from == to
                # dup2 onto itself would keep FD_CLOEXEC; clear it instead.
                fail.call(OP_DUP2) if LibC.fcntl(to, LibC::F_SETFD, 0) < 0
              elsif LibC.dup2(from, to) < 0
                fail.call(OP_DUP2)
              end
            end
            close_fds.each { |fd| LibC.close(fd) }

            unless exec
              # The jail is entered: tell the parent before running user code.
              writer.close
            end
            yield report
          end
        ensure
          writer.close
        end

        buf = Bytes.new(8)
        got = reader.read_fully?(buf)
        reader.close
        if got
          op = IO::ByteFormat::SystemEndian.decode(Int32, buf[0, 4])
          errno = IO::ByteFormat::SystemEndian.decode(Int32, buf[4, 4])
          pd.wait
          pd.close
          raise error_for(jid, op, Errno.new(errno))
        end
        pd
      end

      # Child side: sends {op, errno} to the parent and exits with 127.
      def self.report_failure(fd : Int32, op : Int32) : NoReturn
        data = StaticArray[op, Errno.value.value]
        LibC.write(fd, data.to_unsafe.as(Void*), sizeof(typeof(data)))
        LibC._exit(127)
      end

      private def self.error_for(jid : Int32, op : Int32, errno : Errno) : Error
        case op
        when OP_ATTACH
          if errno.einval? || errno.enoent?
            NotFoundError.new("jail_attach", "jail_attach: jail #{jid} not found", errno)
          else
            Error.from_errno("jail_attach", errno)
          end
        when OP_CHDIR then Error.from_errno("chdir", errno)
        when OP_DUP2  then Error.from_errno("dup2", errno)
        else               ExecError.new("execve", "execve: #{errno.message}", errno)
        end
      end

      # Tries each candidate path with execve(2). Returns only on failure,
      # with errno of the most relevant attempt (like execvp(3)).
      def self.exec(candidates : Array(String), argv : Array(UInt8*), envp : Array(UInt8*)) : Nil
        saved = Errno::ENOENT
        candidates.each do |path|
          LibC.execve(path, argv.to_unsafe, envp.to_unsafe)
          errno = Errno.value
          # Keep searching PATH past "not here"; report anything else (e.g.
          # EACCES) like execvp(3) does.
          saved = errno unless errno.enoent? || errno.enotdir?
        end
        Errno.value = saved
      end
    end
  {% end %}

  class Handle
    # Starts `command` inside the jail and returns at once.
    #
    # The command is looked up *inside the jail*: a name without `/` is
    # searched in `PATH` (from `env`, else the current environment, else
    # `/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin`).
    # `chdir` is relative to the jail root, where the command starts by
    # default. `env` is merged into the current environment unless
    # `clear_env` is set (a `nil` value removes a variable).
    #
    # Errors entering the jail or executing the command are raised here
    # (`NotFoundError`, `PermissionError`, `ExecError`, …), not reported
    # as an exit status.
    #
    # Requires the single-threaded runtime (`-D without_mt`), like
    # `Capsicum.pdfork`.
    #
    # ```
    # nginx = jail.spawn("/usr/local/sbin/nginx", ["-g", "daemon off;"], output: :pipe)
    # nginx.output.try &.gets
    # nginx.kill
    # nginx.wait
    # ```
    def spawn(command : String, args : Enumerable(String)? = nil,
              env : ::Process::Env = nil, clear_env : Bool = false,
              chdir : Path | String? = nil,
              input : Process::Stdio = ::Process::Redirect::Close,
              output : Process::Stdio = ::Process::Redirect::Close,
              error : Process::Stdio = ::Process::Redirect::Close,
              daemon : Bool = false) : Process
      {% if flag?(:freebsd) %}
        environment = build_env(env, clear_env)
        candidates = exec_candidates(command, environment)
        argv_strings = [command] + (args.try(&.to_a) || [] of String)
        env_strings = environment.map { |key, value| "#{key}=#{value}" }
        argv = argv_strings.map(&.to_unsafe) << Pointer(UInt8).null
        envp = env_strings.map(&.to_unsafe) << Pointer(UInt8).null

        copiers = [] of Channel(Nil)
        parent_ends = [] of IO::FileDescriptor
        child_ends = [] of IO::FileDescriptor
        stdio = [] of {Int32, Int32}
        close_fds = [] of Int32
        pipes = { {input, 0}, {output, 1}, {error, 2} }.map do |(spec, target)|
          setup_stdio(spec, target, stdio, close_fds, copiers, parent_ends, child_ends)
        end

        begin
          pd = Launcher.launch(@jid, attach_fd, daemon, chdir.try(&.to_s), stdio, close_fds, exec: true) do |report|
            Launcher.exec(candidates, argv, envp)
            Launcher.report_failure(report, Launcher::OP_EXEC)
          end
        rescue ex
          parent_ends.each(&.close)
          raise ex
        ensure
          child_ends.each(&.close)
        end
        Process.new(pd, pipes[0], pipes[1], pipes[2], copiers)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Runs `command` inside the jail and waits for it (see `#spawn`).
    # Pass an `IO` such as `IO::Memory` to capture output.
    #
    # ```
    # out = IO::Memory.new
    # status = jail.run("hostname", output: out)
    # out.to_s # => "web.example.org\n"
    # ```
    def run(command : String, args : Enumerable(String)? = nil,
            env : ::Process::Env = nil, clear_env : Bool = false,
            chdir : Path | String? = nil,
            input : Process::Stdio = ::Process::Redirect::Close,
            output : Process::Stdio = ::Process::Redirect::Close,
            error : Process::Stdio = ::Process::Redirect::Close) : ::Process::Status
      process = spawn(command, args, env: env, clear_env: clear_env, chdir: chdir,
        input: input, output: output, error: error)
      begin
        process.wait
      ensure
        process.close
      end
    end

    # Forks a child that enters the jail and runs the block there. The block's
    # return value (an `Int32`, anything else counts as 0) is the exit code;
    # an uncaught exception exits with 1. The parent continues unconfined.
    #
    # Inside the block the process is jailed: its root is the jail's `path`,
    # and its hostname, network and privileges are the jail's. Requires the
    # single-threaded runtime (`-D without_mt`).
    #
    # ```
    # pd = jail.fork { System.hostname == "web.example.org" ? 0 : 1 }
    # pd.wait.try &.exit_code # => 0
    # ```
    def fork(chdir : Path | String? = nil, daemon : Bool = false, & : -> _) : Capsicum::ProcessDescriptor
      {% if flag?(:freebsd) %}
        Launcher.launch(@jid, attach_fd, daemon, chdir.try(&.to_s), [] of {Int32, Int32}, [] of Int32, exec: false) do |_report|
          result = yield
          result.is_a?(Int32) ? result : 0
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Moves the *current* process into the jail (`jail_attach(2)`). This is
    # irreversible: the root directory changes to the jail's `path` and the
    # process keeps the jail's restrictions for the rest of its life. Open
    # file descriptors stay usable. Prefer `#spawn` / `#fork` in programs
    # that must keep running on the host.
    def attach! : Nil
      if desc = @descriptor
        desc.check_open!
        {% if flag?(:freebsd) %}
          if LibJail.jail_attach_jd(desc.fd) != 0
            errno = Errno.value
            raise NotFoundError.new("jail_attach_jd", "jail_attach_jd: jail #{@jid} not found", errno) if errno.enoent? || errno.einval?
            raise Error.from_errno("jail_attach_jd", errno)
          end
        {% else %}
          raise UnsupportedPlatformError.new
        {% end %}
      else
        Jail.attach!(@jid)
      end
    end

    private def attach_fd : Int32?
      if desc = @descriptor
        desc.check_open!
        desc.fd
      end
    end

    {% if flag?(:freebsd) %}
      private def build_env(env : ::Process::Env, clear_env : Bool) : Hash(String, String)
        result = clear_env ? {} of String => String : ENV.to_h
        env.try &.each do |key, value|
          if value
            result[key] = value
          else
            result.delete(key)
          end
        end
        result
      end

      private def exec_candidates(command : String, environment : Hash(String, String)) : Array(String)
        return [command] if command.includes?('/')
        path = environment["PATH"]? || ENV["PATH"]? || "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin"
        path.split(':').map { |dir| dir.empty? ? command : File.join(dir, command) }
      end

      # Translates one stdio spec into a dup2 for the child. Returns the
      # parent's pipe end for `Redirect::Pipe`, nil otherwise.
      private def setup_stdio(spec : Process::Stdio, target : Int32,
                              stdio : Array({Int32, Int32}), close_fds : Array(Int32),
                              copiers : Array(Channel(Nil)),
                              parent_ends : Array(IO::FileDescriptor),
                              child_ends : Array(IO::FileDescriptor)) : IO::FileDescriptor?
        case spec
        when ::Process::Redirect::Inherit
          nil
        when ::Process::Redirect::Close
          null = File.open(File::NULL, target == 0 ? "r" : "w")
          child_ends << null
          stdio << {null.fd, target}
          nil
        when ::Process::Redirect::Pipe
          parent_end, child_end = stdio_pipe(target)
          parent_ends << parent_end
          child_ends << child_end
          stdio << {child_end.fd, target}
          close_fds << parent_end.fd
          parent_end
        when IO::FileDescriptor
          stdio << {spec.fd, target}
          nil
        when IO
          parent_end, child_end = stdio_pipe(target)
          parent_ends << parent_end
          child_ends << child_end
          stdio << {child_end.fd, target}
          close_fds << parent_end.fd
          done = Channel(Nil).new(1)
          copiers << done
          ::spawn do
            if target == 0
              IO.copy(spec, parent_end) rescue nil
              parent_end.close
            else
              IO.copy(parent_end, spec) rescue nil
            end
          ensure
            done.send(nil)
          end
          nil
        end
      end

      # A pipe whose child end is blocking (the jailed command uses plain
      # read/write) and whose parent end is evented.
      private def stdio_pipe(target : Int32) : {IO::FileDescriptor, IO::FileDescriptor}
        if target == 0
          child_end, parent_end = IO.pipe(read_blocking: true, write_blocking: false)
        else
          parent_end, child_end = IO.pipe(read_blocking: false, write_blocking: true)
        end
        {parent_end, child_end}
      end
    {% end %}
  end

  # Moves the current process into jail `jid` (`jail_attach(2)`); see
  # `Handle#attach!`. Irreversible.
  def self.attach!(jid : Int) : Nil
    {% if flag?(:freebsd) %}
      if LibJail.jail_attach(jid.to_i32) != 0
        errno = Errno.value
        raise NotFoundError.new("jail_attach", "jail_attach: jail #{jid} not found", errno) if errno.einval?
        raise Error.from_errno("jail_attach", errno)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
