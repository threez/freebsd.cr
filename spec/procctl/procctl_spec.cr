require "./spec_helper"

lib LibC
  fun setsid : PidT
end

private alias P = FreeBSD::Procctl

describe "FreeBSD::Procctl" do
  describe "Target" do
    it "describes a pid, a group and the caller" do
      P::Target.self.self?.should be_true
      P::Target.pid(Process.pid).self?.should be_true
      P::Target.pid(1).self?.should be_false
      P::Target.group(0).self?.should be_false
      P::Target.pid(7).to_s.should eq("pid 7")
      P::Target.group(7).to_s.should eq("pgrp 7")
    end
  end

  describe "errors" do
    it "maps errnos to classes" do
      P::Error.from_errno("x", Errno::EPERM).should be_a(P::PermissionError)
      P::Error.from_errno("x", Errno::ESRCH).should be_a(P::NotFoundError)
      P::Error.from_errno("x", Errno::EBUSY).should be_a(P::BusyError)
      P::Error.from_errno("x", Errno::EINVAL).should be_a(P::InvalidError)
      P::Error.from_errno("x", Errno::EIO).should be_a(P::SystemError)
      {% if flag?(:freebsd) %}
        P::Error.from_errno("x", Errno.new(94)).should be_a(P::CapabilityModeError)
      {% end %}
      P::Error.from_errno("PROC_X", Errno::EPERM).message.to_s.should contain("PROC_X")
    end
  end

  describe "status queries" do
    it "reads the status of this process" do
      {% if flag?(:freebsd) %}
        P.pdeathsig.should be_nil
        P.no_new_privs?.should be_false
        P.aslr.policy.should be_a(P::Policy)
        P.protmax.policy.should be_a(P::Policy)
        P.stackgap.should_not eq(P::StackGap::None)
        P.trapcap?.should be_a(Bool)
        P.trace_status.traced?.should be_false
        P.wxmap.should be_a(P::WxMap)
        P.logsigexit.should be_a(P::Policy)
        P.aslr(P::Target.pid(Process.pid)).should eq(P.aslr)
      {% else %}
        expect_raises(P::UnsupportedPlatformError) { P.aslr }
      {% end %}
    end

    it "reports ESRCH for a missing process" do
      {% if flag?(:freebsd) %}
        expect_raises(P::NotFoundError) { P.aslr(P::Target.pid(2_000_000_000)) }
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end

    it "rejects a bad id type value through the kernel" do
      {% if flag?(:freebsd) %}
        # pdeathsig only works for the caller (idtype P_PID, id self).
        value = 0
        expect_raises(P::InvalidError) { P.request(P::Cmd::PDEATHSIG_STATUS, pointerof(value), P::Target.group(0), "PROC_PDEATHSIG_STATUS") }
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end
  end

  describe "controls (in a forked child)" do
    it "sets and reads the parent death signal" do
      {% if flag?(:freebsd) %}
        procctl_child do
          P.pdeathsig = Signal::USR1
          P.pdeathsig.should eq(Signal::USR1)
          P.pdeathsig = nil
          P.pdeathsig.should be_nil
        end
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end

    it "makes no_new_privs irreversible" do
      {% if flag?(:freebsd) %}
        procctl_child do
          P.no_new_privs?.should be_false
          P.no_new_privs!
          P.no_new_privs?.should be_true
          P.no_new_privs?(P::Target.pid(Process.pid)).should be_true
        end
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end

    it "round-trips the ASLR policy" do
      {% if flag?(:freebsd) %}
        procctl_child do
          P.aslr = P::Policy::ForceDisable
          P.aslr.policy.should eq(P::Policy::ForceDisable)
          P.aslr = P::Policy::ForceEnable
          P.aslr.policy.should eq(P::Policy::ForceEnable)
          P.aslr = P::Policy::NoForce
          P.aslr.policy.should eq(P::Policy::NoForce)
        end
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end

    it "round-trips the implicit PROT_MAX policy" do
      {% if flag?(:freebsd) %}
        procctl_child do
          P.set_protmax(P::Policy::ForceDisable)
          P.protmax.policy.should eq(P::Policy::ForceDisable)
          P.set_protmax(P::Policy::NoForce)
          P.protmax.policy.should eq(P::Policy::NoForce)
        end
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end

    it "disables stack gaps and refuses to re-enable them" do
      {% if flag?(:freebsd) %}
        procctl_child do
          P.stackgap = P::StackGap::Disable
          P.stackgap.disable?.should be_true
          expect_raises(P::InvalidError) { P.stackgap = P::StackGap::Enable }
        end
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end

    it "toggles the capability-violation trap" do
      {% if flag?(:freebsd) %}
        procctl_child do
          P.trapcap = true
          P.trapcap?.should be_true
          P.trapcap = false
          P.trapcap?.should be_false
        end
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end

    it "disables and re-enables tracing" do
      {% if flag?(:freebsd) %}
        procctl_child do
          P.trace(P::Trace::Disable)
          P.trace_status.disabled?.should be_true
          P.trace(P::Trace::Enable)
          P.trace_status.disabled?.should be_false
          P.trace(P::Trace::DisableExec)
          P.trace_status.disabled?.should be_true
        end
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end

    it "round-trips sigexit logging and W^X" do
      {% if flag?(:freebsd) %}
        procctl_child do
          P.set_logsigexit(P::Policy::ForceEnable)
          P.logsigexit.should eq(P::Policy::ForceEnable)
          P.set_logsigexit(P::Policy::ForceDisable)
          P.logsigexit.should eq(P::Policy::ForceDisable)
          P.set_logsigexit(P::Policy::NoForce)
          P.logsigexit.should eq(P::Policy::NoForce)
          P.set_wxmap(P::WxMap::DisallowExec)
          P.wxmap.disallow_exec?.should be_true
        end
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end

    it "applies a control to a process group" do
      {% if flag?(:freebsd) %}
        procctl_child do
          # Lead a group of its own first: a group request reaches every
          # member, and the child shares the test runner's group (trapcap on
          # the runner would make every fixture it starts die with SIGTRAP
          # at its first capability violation).
          (LibC.setsid > 0).should be_true # a new session: its own group
          P.set_trapcap(true, P::Target.group(LibC.getpgid(0)))
          P.trapcap?.should be_true
        end
      {% else %}
        pending!("FreeBSD only")
      {% end %}
    end
  end
end
