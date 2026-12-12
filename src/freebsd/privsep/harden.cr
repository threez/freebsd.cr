require "./lib_privsep"
require "./errors"

module FreeBSD::Privsep
  @@hardened = false

  # Make this process hard to inspect from the outside:
  #
  # * `procctl(PROC_TRACE_CTL, PROC_TRACE_CTL_DISABLE)` — refuse `ptrace(2)`
  #   attach (debuggers, `truss`), `/proc`-style memory access, and core
  #   dumps, even from another process running as the same uid. A process
  #   that holds a secret (e.g. a KMS key) is otherwise readable by any code
  #   that compromises a sibling running under the same user. Root is not
  #   stopped: `PRIV_DEBUG_DENIED` overrides it by design.
  # * `setrlimit(RLIMIT_CORE, 0)` — belt and braces: no core file even if
  #   tracing gets re-enabled (only possible from inside this process).
  #
  # The `harden` directive calls this; it runs by default in every child
  # process of a `Sandbox.define` graph. Call it before `cap_enter`. The
  # trace setting is inherited across `fork` and kept across `exec` of
  # non-setuid images.
  def self.harden! : Nil
    {% if flag?(:freebsd) %}
      @@hardened = true
      arg = LibPrivsep::PROC_TRACE_CTL_DISABLE
      if LibPrivsep.procctl(LibPrivsep::P_PID, LibC.getpid.to_i64, LibPrivsep::PROC_TRACE_CTL, pointerof(arg).as(Void*)) != 0
        raise ::FreeBSD::Capsicum::Error.from_errno("procctl(PROC_TRACE_CTL)")
      end
      limit = LibC::Rlimit.new(rlim_cur: 0, rlim_max: 0)
      if LibPrivsep.setrlimit(LibPrivsep::RLIMIT_CORE, pointerof(limit)) != 0
        raise ::FreeBSD::Capsicum::Error.from_errno("setrlimit(RLIMIT_CORE)")
      end
    {% elsif flag?(:dragonfly) %}
      # No procctl(PROC_TRACE_CTL) on DragonFly; at least suppress core files.
      limit = LibC::Rlimit.new(rlim_cur: 0, rlim_max: 0)
      if LibPrivsep.setrlimit(LibPrivsep::RLIMIT_CORE, pointerof(limit)) != 0
        raise ::FreeBSD::Capsicum::Error.from_errno("setrlimit(RLIMIT_CORE)")
      end
    {% else %}
      raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
    {% end %}
  end

  # True if tracing (ptrace attach, core dumps) is disabled for this process,
  # i.e. `harden!` ran here or in an ancestor before the fork. `procctl(2)`
  # is not permitted in capability mode; once sandboxed this reports whether
  # `harden!` ran in this process.
  def self.trace_disabled? : Bool
    {% if flag?(:freebsd) %}
      status = 0
      if LibPrivsep.procctl(LibPrivsep::P_PID, LibC.getpid.to_i64, LibPrivsep::PROC_TRACE_STATUS, pointerof(status).as(Void*)) != 0
        return @@hardened if Errno.value.value == ::FreeBSD::Capsicum::ECAPMODE
        raise ::FreeBSD::Capsicum::Error.from_errno("procctl(PROC_TRACE_STATUS)")
      end
      status == -1
    {% else %}
      false
    {% end %}
  end
end
