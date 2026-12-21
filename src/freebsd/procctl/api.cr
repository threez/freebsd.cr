module FreeBSD::Procctl
  # Which processes a control applies to: one pid, or a process group.
  # pid or group 0 means the calling process (its group for `group`).
  # With a group, the kernel applies the request to as many members as it
  # can and only fails when none succeeded.
  struct Target
    getter? group : Bool
    getter id : Int64

    def initialize(@id : Int64, @group : Bool = false)
    end

    # The calling process.
    def self.self : Target
      new(0_i64)
    end

    def self.pid(pid : Int) : Target
      new(pid.to_i64)
    end

    def self.group(pgid : Int) : Target
      new(pgid.to_i64, true)
    end

    # True for the calling process (pid 0 or its own pid).
    def self? : Bool
      !group? && (id == 0 || id == Process.pid)
    end

    # :nodoc:
    def idtype : Int32
      {% if flag?(:freebsd) %}group? ? LibProcctl::P_PGID : LibProcctl::P_PID{% else %}0{% end %}
    end

    def to_s(io : IO) : Nil
      io << (group? ? "pgrp " : "pid ") << id
    end
  end

  # ASLR, implicit PROT_MAX and sigexit logging share this shape: force
  # on, force off, or follow the system-wide sysctl.
  enum Policy
    ForceEnable
    ForceDisable
    NoForce
  end

  # Result of `Procctl.aslr`: the configured *policy* and whether the
  # currently executing image of the process actually runs with ASLR.
  record AslrStatus, policy : Policy, active : Bool

  # Result of `Procctl.protmax`.
  record ProtmaxStatus, policy : Policy, active : Bool

  # Stack gap state (`Procctl.stackgap`): a bit set, as the kernel
  # reports it.
  @[Flags]
  enum StackGap
    Enable      = 0x1
    Disable     = 0x2
    EnableExec  = 0x4
    DisableExec = 0x8
  end

  # Tracing control (`Procctl.trace`).
  enum Trace
    # Re-enable tracing after `Disable`; only allowed for the caller.
    Enable = 1
    # No ptrace/ktrace/dtrace/core dumps; re-enabled by execve(2).
    Disable = 2
    # As `Disable`, but kept across execve(2).
    DisableExec = 3
  end

  # Result of `Procctl.trace_status`: `disabled?`, or the pid of the
  # attached debugger.
  record TraceStatus, disabled : Bool, tracer : Int32? do
    def disabled? : Bool
      disabled
    end

    def traced? : Bool
      !tracer.nil?
    end
  end

  # W^X mapping control (`Procctl.wxmap`).
  @[Flags]
  enum WxMap : UInt32
    Permit       = 0x1
    DisallowExec = 0x2
    # Reported only: the address space enforces W^X and has never held a
    # writable+executable mapping.
    Enforce = 0x80000000
  end

  # Sends one control request. *value* is read and, for status requests,
  # written back through the pointer.
  # :nodoc:
  def self.request(cmd : Int32, data : Pointer, target : Target, op : String) : Nil
    {% if flag?(:freebsd) %}
      if LibProcctl.procctl(target.idtype, target.id, cmd, data.as(Void*)) != 0
        raise Error.from_errno(op)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  private def self.set_int(cmd : Int32, value : Int32, target : Target, op : String) : Nil
    request(cmd, pointerof(value), target, op)
  end

  private def self.get_int(cmd : Int32, target : Target, op : String) : Int32
    value = 0
    request(cmd, pointerof(value), target, op)
    value
  end

  private def self.get_uint(cmd : Int32, target : Target, op : String) : UInt32
    value = 0_u32
    request(cmd, pointerof(value), target, op)
    value
  end

  # ---- parent death signal ------------------------------------------------

  # The signal delivered to the calling process when its parent exits, or
  # nil when none is requested (`PROC_PDEATHSIG_STATUS`).
  def self.pdeathsig : Signal?
    sig = get_int(Cmd::PDEATHSIG_STATUS, Target.self, "PROC_PDEATHSIG_STATUS")
    sig == 0 ? nil : Signal.from_value(sig)
  end

  # Requests *signal* when the parent of the calling process exits; nil
  # cancels. Not inherited by children and cleared by exec of setuid
  # images (`PROC_PDEATHSIG_CTL`).
  def self.pdeathsig=(signal : Signal?) : Signal?
    set_int(Cmd::PDEATHSIG_CTL, signal ? signal.value : 0, Target.self, "PROC_PDEATHSIG_CTL")
    signal
  end

  # ---- no new privileges --------------------------------------------------

  # Makes execve(2) ignore the set-user-ID and set-group-ID bits in
  # *target* and its future descendants. Irreversible
  # (`PROC_NO_NEW_PRIVS_CTL`).
  def self.no_new_privs!(target : Target = Target.self) : Nil
    set_int(Cmd::NO_NEW_PRIVS_CTL, 1, target, "PROC_NO_NEW_PRIVS_CTL")
  end

  # True when set-ID bits are being ignored for *target*.
  def self.no_new_privs?(target : Target = Target.self) : Bool
    get_int(Cmd::NO_NEW_PRIVS_STATUS, target, "PROC_NO_NEW_PRIVS_STATUS") == 1
  end

  # ---- ASLR / protmax -----------------------------------------------------

  # ASLR policy of *target* for images it execs, and whether its current
  # image uses ASLR (`PROC_ASLR_STATUS`).
  def self.aslr(target : Target = Target.self) : AslrStatus
    raw = get_uint(Cmd::ASLR_STATUS, target, "PROC_ASLR_STATUS")
    AslrStatus.new(Policy.from_value((raw & ~ACTIVE_BIT).to_i - 1), (raw & ACTIVE_BIT) != 0)
  end

  # Sets the ASLR policy for images exec'd by *target* and its
  # descendants (`PROC_ASLR_CTL`). The elfctl(1) `noaslr` flag and setuid
  # images still win.
  def self.set_aslr(policy : Policy, target : Target = Target.self) : Nil
    set_int(Cmd::ASLR_CTL, policy.value + 1, target, "PROC_ASLR_CTL")
  end

  def self.aslr=(policy : Policy) : Policy
    set_aslr(policy)
    policy
  end

  # Implicit PROT_MAX policy of *target* (`PROC_PROTMAX_STATUS`).
  def self.protmax(target : Target = Target.self) : ProtmaxStatus
    raw = get_uint(Cmd::PROTMAX_STATUS, target, "PROC_PROTMAX_STATUS")
    ProtmaxStatus.new(Policy.from_value((raw & ~ACTIVE_BIT).to_i - 1), (raw & ACTIVE_BIT) != 0)
  end

  # Sets the implicit PROT_MAX policy (`PROC_PROTMAX_CTL`).
  def self.set_protmax(policy : Policy, target : Target = Target.self) : Nil
    set_int(Cmd::PROTMAX_CTL, policy.value + 1, target, "PROC_PROTMAX_CTL")
  end

  # ---- stack gap ----------------------------------------------------------

  # Stack gap state of *target* (`PROC_STACKGAP_STATUS`).
  def self.stackgap(target : Target = Target.self) : StackGap
    StackGap.from_value(get_int(Cmd::STACKGAP_STATUS, target, "PROC_STACKGAP_STATUS"))
  end

  # Sets stack gap flags (`PROC_STACKGAP_CTL`). `Disable` cannot be undone
  # for the current address space; `Enable` while disabled fails with
  # `InvalidError`.
  def self.set_stackgap(flags : StackGap, target : Target = Target.self) : Nil
    set_int(Cmd::STACKGAP_CTL, flags.value, target, "PROC_STACKGAP_CTL")
  end

  def self.stackgap=(flags : StackGap) : StackGap
    set_stackgap(flags)
    flags
  end

  # ---- capability-mode trap -----------------------------------------------

  # True when a synchronous SIGTRAP is raised for capability-mode
  # violations (ENOTCAPABLE / ECAPMODE) in *target*
  # (`PROC_TRAPCAP_STATUS`). The global `kern.trap_enotcap` is separate.
  def self.trapcap?(target : Target = Target.self) : Bool
    get_int(Cmd::TRAPCAP_STATUS, target, "PROC_TRAPCAP_STATUS") == 1
  end

  # Enables or disables the capability-violation SIGTRAP; inherited by
  # children and kept across exec (`PROC_TRAPCAP_CTL`).
  def self.set_trapcap(enabled : Bool, target : Target = Target.self) : Nil
    set_int(Cmd::TRAPCAP_CTL, enabled ? 1 : 2, target, "PROC_TRAPCAP_CTL")
  end

  def self.trapcap=(enabled : Bool) : Bool
    set_trapcap(enabled)
    enabled
  end

  # ---- tracing --------------------------------------------------------------

  # Enables or disables tracing (ptrace, ktrace, dtrace, hwpmc, core
  # dumps) of *target* (`PROC_TRACE_CTL`). `BusyError` when it is being
  # traced; re-enabling is only allowed for the caller itself.
  def self.trace(mode : Trace, target : Target = Target.self) : Nil
    set_int(Cmd::TRACE_CTL, mode.value, target, "PROC_TRACE_CTL")
  end

  # Tracing status of *target* (`PROC_TRACE_STATUS`).
  def self.trace_status(target : Target = Target.self) : TraceStatus
    value = get_int(Cmd::TRACE_STATUS, target, "PROC_TRACE_STATUS")
    case value
    when -1 then TraceStatus.new(true, nil)
    when  0 then TraceStatus.new(false, nil)
    else         TraceStatus.new(false, value)
    end
  end

  # ---- W^X, sigexit logging, OOM protection -------------------------------

  # W^X mapping state of *target* (`PROC_WXMAP_STATUS`).
  def self.wxmap(target : Target = Target.self) : WxMap
    WxMap.from_value(get_uint(Cmd::WXMAP_STATUS, target, "PROC_WXMAP_STATUS"))
  end

  # Permits or (for future execs) disallows writable+executable mappings
  # (`PROC_WXMAP_CTL`).
  def self.set_wxmap(flags : WxMap, target : Target = Target.self) : Nil
    set_int(Cmd::WXMAP_CTL, flags.value.to_i, target, "PROC_WXMAP_CTL")
  end

  # Whether exits by core-dumping signals are logged (`NoForce` follows
  # `kern.logsigexit`) (`PROC_LOGSIGEXIT_STATUS`).
  def self.logsigexit(target : Target = Target.self) : Policy
    # Kernel values: NOFORCE 1, FORCE_ENABLE 2, FORCE_DISABLE 3.
    case get_int(Cmd::LOGSIGEXIT_STATUS, target, "PROC_LOGSIGEXIT_STATUS")
    when 2 then Policy::ForceEnable
    when 3 then Policy::ForceDisable
    else        Policy::NoForce
    end
  end

  def self.set_logsigexit(policy : Policy, target : Target = Target.self) : Nil
    value = case policy
            in .force_enable?  then 2
            in .force_disable? then 3
            in .no_force?      then 1
            end
    set_int(Cmd::LOGSIGEXIT_CTL, value, target, "PROC_LOGSIGEXIT_CTL")
  end

  # Marks *target* as protected from the out-of-memory killer
  # (`PROC_SPROTECT`, like protect(1)); *descend* includes current
  # children, *inherit* future ones.
  def self.protect(on : Bool = true, *, descend : Bool = false, inherit : Bool = false, target : Target = Target.self) : Nil
    value = on ? 1 : 2
    value |= 0x10 if descend
    value |= 0x20 if inherit
    set_int(Cmd::SPROTECT, value, target, "PROC_SPROTECT")
  end

  # procctl(2) command numbers (<sys/procctl.h>), defined on every platform.
  module Cmd
    SPROTECT            =  1
    TRACE_CTL           =  7
    TRACE_STATUS        =  8
    TRAPCAP_CTL         =  9
    TRAPCAP_STATUS      = 10
    PDEATHSIG_CTL       = 11
    PDEATHSIG_STATUS    = 12
    ASLR_CTL            = 13
    ASLR_STATUS         = 14
    PROTMAX_CTL         = 15
    PROTMAX_STATUS      = 16
    STACKGAP_CTL        = 17
    STACKGAP_STATUS     = 18
    NO_NEW_PRIVS_CTL    = 19
    NO_NEW_PRIVS_STATUS = 20
    WXMAP_CTL           = 21
    WXMAP_STATUS        = 22
    LOGSIGEXIT_CTL      = 23
    LOGSIGEXIT_STATUS   = 24
  end

  # Bit the kernel or-s into ASLR and PROT_MAX status when the current
  # image has the feature active.
  ACTIVE_BIT = 0x80000000_u32
end
