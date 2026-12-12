require "./spec_helper"

describe FreeBSD::Jail::Handle do
  describe "#spawn / #run / #fork (unprivileged)" do
    it_on_capsicum "reports a failed jail_attach from the child as an exception" do
      ghost = FreeBSD::Jail::Handle.new(999_999)
      error_class = JAIL_ROOT ? FreeBSD::Jail::NotFoundError : FreeBSD::Jail::PermissionError
      expect_raises(error_class, /jail_attach/) { ghost.spawn("/bin/echo") }
      expect_raises(error_class, /jail_attach/) { ghost.run("/bin/echo", output: IO::Memory.new) }
      expect_raises(error_class, /jail_attach/) { ghost.fork { 0 } }
      expect_raises(error_class, /jail_attach/) { ghost.attach! }
    end
  end

  # Root-only: these enter real jails (CI runs the specs as root).
  describe "#spawn / #run / #fork (root)" do
    it "runs a command inside the jail and captures its output" do
      pending!("requires root") unless JAIL_ROOT
      with_test_jail("run", {"host.hostname" => "run.test"} of String => FreeBSD::Jail::Value) do |jail|
        captured = IO::Memory.new
        status = jail.run("/bin/hostname", output: captured)
        status.success?.should be_true
        captured.to_s.should eq("run.test\n")
      end
    end

    it "searches PATH inside the jail" do
      pending!("requires root") unless JAIL_ROOT
      with_test_jail("path", {"host.hostname" => "path.test"} of String => FreeBSD::Jail::Value) do |jail|
        captured = IO::Memory.new
        jail.run("hostname", output: captured, env: {"PATH" => "/nonexistent:/bin"}).success?.should be_true
        captured.to_s.should eq("path.test\n")
      end
    end

    it "passes arguments, environment, stdin and working directory" do
      pending!("requires root") unless JAIL_ROOT
      with_test_jail("env") do |jail|
        captured = IO::Memory.new
        err = IO::Memory.new
        status = jail.run("/bin/sh", ["-c", "echo \"$GREETING $(pwd)\"; cat; echo oops >&2; exit 3"],
          env: {"GREETING" => "hello"}, chdir: "/tmp",
          input: IO::Memory.new("from stdin\n"), output: captured, error: err)
        status.exit_code.should eq(3)
        captured.to_s.should eq("hello /tmp\nfrom stdin\n")
        err.to_s.should eq("oops\n")
      end
    end

    it "clears the environment on request" do
      pending!("requires root") unless JAIL_ROOT
      with_test_jail("clearenv") do |jail|
        captured = IO::Memory.new
        jail.run("/usr/bin/env", clear_env: true, env: {"ONLY" => "this"}, output: captured)
        captured.to_s.should eq("ONLY=this\n")
      end
    end

    it "streams through pipes and can be killed" do
      pending!("requires root") unless JAIL_ROOT
      with_test_jail("pipe") do |jail|
        process = jail.spawn("/bin/sh", ["-c", "echo ready; exec sleep 60"], output: :pipe)
        begin
          process.pid.should be > 0
          (process.output || fail "no output pipe").gets.should eq("ready")
          process.kill(Signal::KILL)
          status = process.wait
          status.signal_exit?.should be_true
          status.exit_signal?.should eq(Signal::KILL)
          process.terminated?.should be_true
        ensure
          process.close
        end
      end
    end

    it "raises ExecError when the command does not exist in the jail" do
      pending!("requires root") unless JAIL_ROOT
      with_test_jail("noexec") do |jail|
        expect_raises(FreeBSD::Jail::ExecError, /No such file/) do
          jail.spawn("/nonexistent/command")
        end
        expect_raises(FreeBSD::Jail::ExecError) do
          jail.spawn("no-such-command-anywhere")
        end
      end
    end

    it "raises when chdir fails inside the jail" do
      pending!("requires root") unless JAIL_ROOT
      with_test_jail("chdir") do |jail|
        expect_raises(FreeBSD::Jail::Error, /chdir/) do
          jail.spawn("/bin/pwd", chdir: "/nonexistent")
        end
      end
    end

    it "forks a Crystal block into the jail" do
      pending!("requires root") unless JAIL_ROOT
      with_test_jail("fork", {"host.hostname" => "fork.test"} of String => FreeBSD::Jail::Value) do |jail|
        pd = jail.fork do
          # Jailed: the hostname is the jail's, and the jail cannot see itself.
          next 2 unless System.hostname == "fork.test"
          next 3 unless FreeBSD::Jail.find(jail.jid).nil?
          0
        end
        (pd.wait || fail "no status").exit_code.should eq(0)
        pd.close
      end
    end

    it "attaches the current process with attach!" do
      pending!("requires root") unless JAIL_ROOT
      with_test_jail("attach", {"host.hostname" => "attach.test"} of String => FreeBSD::Jail::Value) do |jail|
        pd = FreeBSD::Capsicum.pdfork do
          jail.attach!
          System.hostname == "attach.test" ? 0 : 1
        end
        (pd.wait || fail "no status").exit_code.should eq(0)
        pd.close
      end
    end
  end
end
