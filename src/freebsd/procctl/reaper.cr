module FreeBSD::Procctl
  # Process reaping (`PROC_REAP_*`): make the calling process the "init"
  # of everything it starts. Orphaned descendants are reparented to the
  # reaper instead of init(8), can be listed, signalled as a set, and
  # waited for. This is how a supervisor or container init avoids leaked
  # double-forked daemons.
  #
  # ```
  # FreeBSD::Procctl::Reaper.supervise(grace: 3.seconds) do |reaper|
  #   Process.new("/bin/sh", ["-c", "sleep 100 & sleep 100 & wait"])
  #   reaper.pids.size # => the sh and its two sleeps
  # end                # everything is TERMed, then KILLed after the grace period, and reaped
  # ```
  module Reaper
    # Result of `Reaper.status`.
    record Status, flags : UInt32, children : Int32, descendants : Int32, reaper : Int32, pid : Int32 do
      # The queried process is itself a reaper.
      def owned? : Bool
        (flags & 0x1_u32) != 0
      end

      # The queried process is the root of the reaper tree (init).
      def real_init? : Bool
        (flags & 0x2_u32) != 0
      end

      # The pid of one reaper child, or nil when there is nothing to reap.
      def child_pid : Int32?
        pid < 0 ? nil : pid
      end
    end

    # One descendant of a reaper (`Reaper.pids`). `subtree` is the pid of
    # the reaper's direct child it descends from.
    record Descendant, pid : Int32, subtree : Int32, flags : UInt32 do
      def child? : Bool
        (flags & 0x02_u32) != 0
      end

      # Itself a reaper; its own descendants are not listed.
      def reaper? : Bool
        (flags & 0x04_u32) != 0
      end

      # Exited, waiting to be `wait`ed for.
      def zombie? : Bool
        (flags & 0x08_u32) != 0
      end

      def stopped? : Bool
        (flags & 0x10_u32) != 0
      end

      def exiting? : Bool
        (flags & 0x20_u32) != 0
      end
    end

    # Result of `Reaper.kill`: how many processes were signalled and the
    # first pid that could not be (permissions), if any.
    record KillResult, killed : Int32, failed_pid : Int32?

    # Becomes a reaper for the descendants of the calling process
    # created from now on (`PROC_REAP_ACQUIRE`). `BusyError` when
    # already one.
    def self.acquire : Nil
      Procctl.request(2, Pointer(Void).null, Target.self, "PROC_REAP_ACQUIRE")
    end

    # Stops being a reaper; remaining descendants go to the next reaper
    # up (`PROC_REAP_RELEASE`).
    def self.release : Nil
      Procctl.request(3, Pointer(Void).null, Target.self, "PROC_REAP_RELEASE")
    end

    # True when the calling process (or *pid*) is a reaper.
    def self.reaper?(pid : Int = 0) : Bool
      status(pid).owned?
    end

    # Reaper information for *pid* (default the caller): if it is not a
    # reaper, `reaper` is the pid of the one that adopts its orphans
    # (`PROC_REAP_STATUS`).
    def self.status(pid : Int = 0) : Status
      {% if flag?(:freebsd) %}
        raw = LibProcctl::ReaperStatus.new
        Procctl.request(4, pointerof(raw), Target.pid(pid), "PROC_REAP_STATUS")
        Status.new(raw.rs_flags, raw.rs_children.to_i32, raw.rs_descendants.to_i32, raw.rs_reaper, raw.rs_pid)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Raises `NotReaperError` unless *pid* (default the caller) is itself a
    # reaper. procctl(2) resolves `PROC_REAP_GETPIDS` / `PROC_REAP_KILL` to
    # "the reaper of the process", which for a non-reaper is the next one up
    # the tree, normally init(8): acting on it would list or signal the whole
    # system. For `kill` and `terminate_all` *pid* is always the caller.
    private def self.ensure_reaper!(op : String, pid : Int = 0) : Nil
      info = status(pid)
      return if info.owned?
      who = pid == 0 ? "the calling process" : "pid #{pid}"
      raise NotReaperError.new(op, "procctl #{op}: #{who} is not a reaper (call Reaper.acquire first; its reaper would be pid #{info.reaper})", Errno::EINVAL)
    end

    # The descendants a reaper can reap, current and exiting
    # (`PROC_REAP_GETPIDS`), for the caller or for the reaper *pid*.
    # The list is a snapshot; it may be stale a moment later.
    #
    # Raises `NotReaperError` when the process is not a reaper (instead of
    # silently listing the descendants of the reaper above it).
    def self.pids(pid : Int = 0) : Array(Descendant)
      ensure_reaper!("PROC_REAP_GETPIDS", pid)
      list(pid)
    end

    private def self.list(pid : Int) : Array(Descendant)
      {% if flag?(:freebsd) %}
        capacity = status(pid).descendants + 16
        loop do
          buffer = Slice(LibProcctl::ReaperPidInfo).new(capacity, LibProcctl::ReaperPidInfo.new)
          request = LibProcctl::ReaperPids.new
          request.rp_count = capacity.to_u32
          request.rp_pids = buffer.to_unsafe
          Procctl.request(5, pointerof(request), Target.pid(pid), "PROC_REAP_GETPIDS")
          valid = buffer.select { |info| (info.pi_flags & LibProcctl::REAPER_PIDINFO_VALID) != 0 }
          # A full buffer may have been truncated: retry bigger.
          if valid.size >= capacity
            capacity *= 2
            next
          end
          return valid.map { |info| Descendant.new(info.pi_pid, info.pi_subtree, info.pi_flags) }
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Signals descendants of the calling reaper (`PROC_REAP_KILL`):
    # all of them, only direct *children*, or only the *subtree* below
    # the direct child with that pid. *signal* cannot be 0.
    # `NotReaperError` when the caller is not a reaper (it would otherwise
    # signal everything below init(8)); call `Reaper.acquire` first.
    # `NotFoundError` when there is no one to signal. Succeeds whenever at
    # least one process was signalled (`failed_pid` names the first that
    # was not, e.g. for permissions).
    def self.kill(signal : Signal = Signal::TERM, *, children : Bool = false, subtree : Int? = nil) : KillResult
      {% if flag?(:freebsd) %}
        ensure_reaper!("PROC_REAP_KILL")
        raw = LibProcctl::ReaperKill.new
        raw.rk_sig = signal.value
        raw.rk_flags = 0_u32
        raw.rk_flags |= LibProcctl::REAPER_KILL_CHILDREN if children
        if subtree
          raw.rk_flags |= LibProcctl::REAPER_KILL_SUBTREE
          raw.rk_subtree = subtree.to_i32
        end
        begin
          Procctl.request(6, pointerof(raw), Target.self, "PROC_REAP_KILL")
        rescue ex : Error
          # Quirk (15.2): with REAPER_KILL_CHILDREN the kernel returns ESRCH
          # even after signalling (and EPERM when only some could be
          # signalled); rk_killed tells what happened.
          raise ex if raw.rk_killed == 0
        end
        KillResult.new(raw.rk_killed.to_i32, raw.rk_fpid < 0 ? nil : raw.rk_fpid)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Collects (waitpid) the zombie descendants that are direct children
    # of the caller and returns how many were reaped. Orphans that
    # were reparented to this reaper are its children, so this is the
    # init-style `wait`. Only waits for zombies the kernel lists (never a
    # live child), but a zombie direct child that a Crystal `Process` object
    # still waits for is collected too and that `Process#wait` then loses its
    # exit status; do not mix `reap` with `Process` objects for the same
    # children. `NotReaperError` when the caller is not a reaper.
    def self.reap : Int32
      ensure_reaper!("PROC_REAP_GETPIDS")
      reap_listed
    end

    private def self.reap_listed : Int32
      reaped = 0
      list(0).each do |descendant|
        next unless descendant.zombie? && descendant.child?
        reaped += 1 if LibC.waitpid(descendant.pid, out _status, LibC::WNOHANG) == descendant.pid
      end
      reaped
    end

    # Kills every descendant: SIGTERM (or *signal*) first, SIGKILL when
    # they outlive *grace*, collecting zombies as it goes. Returns the
    # number of distinct processes that were found. Raises `BusyError`
    # when some survive SIGKILL for *kill_timeout* (uninterruptible
    # sleep). Raises `NotReaperError`, before signalling anything, when the
    # caller is not a reaper.
    def self.terminate_all(grace : Time::Span = 5.seconds, signal : Signal = Signal::TERM, kill_timeout : Time::Span = 5.seconds) : Int32
      ensure_reaper!("PROC_REAP_KILL")
      seen = Set(Int32).new
      started = Time.instant
      sent_term = false
      loop do
        reap_listed
        live = list(0)
        live.each { |descendant| seen << descendant.pid }
        return seen.size if live.empty?

        elapsed = Time.instant - started
        if elapsed > grace + kill_timeout
          raise BusyError.new("PROC_REAP_KILL", "procctl PROC_REAP_KILL: #{live.size} descendants survived SIGKILL (#{live.map(&.pid).join(", ")})", Errno::EBUSY)
        end

        begin
          if elapsed > grace
            kill(Signal::KILL)
          elsif !sent_term
            kill(signal)
          end
        rescue NotFoundError
          # all gone between listing and signalling
        end
        sent_term = true
        sleep 10.milliseconds
      end
    end

    # Runs the block as a reaper and cleans up on the way out: becomes a
    # reaper (kept if it already was one), yields it, then
    # `terminate_all` and release — also when the block raises.
    # Descendants created inside the block, however they daemonize, do
    # not outlive it.
    def self.supervise(grace : Time::Span = 5.seconds, signal : Signal = Signal::TERM, & : Reaper.class ->) : Nil
      owned = false
      begin
        acquire
        owned = true
      rescue BusyError
        # already a reaper: leave it that way
      end
      begin
        yield self
      ensure
        begin
          terminate_all(grace, signal)
        ensure
          release if owned
        end
      end
    end
  end
end
