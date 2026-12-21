require "../spec_helper"

# Restartable graph processes (`process :web, restart: …`, `run { }`): built
# fixture program, because a graph forks before the runtime starts.
private RESTART_BIN = File.tempname("privsep_restart", "")

private def run_restart(mode : String) : {Process::Status, String, String}
  unless File.exists?(RESTART_BIN)
    fixture = File.join(__DIR__, "fixtures", "restart.cr")
    build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", RESTART_BIN] + CRYSTAL_BUILD_FLAGS,
      output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
    raise "fixture build failed" unless build.success?
  end
  stdout = IO::Memory.new
  stderr = IO::Memory.new
  status = Process.run(RESTART_BIN, [mode], output: stdout, error: stderr)
  {status, stdout.to_s, stderr.to_s}
end

describe "privsep restartable process" do
  it_on_capsicum "runs plain code in a sandboxed child that talks to main" do
    status, output, err = run_restart("plain")
    status.exit_code.should eq(0), err
    output.should contain("attempt=1 process=web capmode=true pid_differs=true")
  end

  it_on_capsicum "starts the process again, re-executed and sandboxed, after it died" do
    status, output, err = run_restart("crash")
    status.exit_code.should eq(0), err
    output.should contain("exit trapped=false restart=true code=3")
    output.should contain("attempt=2 process=web capmode=true pid_differs=true")
    err.should_not contain("shutting down process group")
  end

  it_on_capsicum "starts the process again after it violated the protocol" do
    status, output, err = run_restart("trap")
    status.exit_code.should eq(0), err
    output.should contain("exit trapped=true restart=true")
    output.should contain("attempt=2 process=web")
    err.should_not contain("shutting down process group")
  end

  it_on_capsicum "does not restart a process that exited cleanly under restart: :on_failure" do
    status, output, err = run_restart("clean")
    status.exit_code.should eq(0), err
    output.should contain("exit trapped=false restart=false code=0")
    output.should contain("attempts=1")
  end

  it_on_capsicum "leaves no process behind" do
    run_restart("crash")
    sleep 300.milliseconds
    output = IO::Memory.new
    Process.run("pgrep", ["-lf", File.basename(RESTART_BIN)], output: output)
    output.to_s.lines.reject(&.blank?).should be_empty
  end
end

Spec.after_suite do
  File.delete(RESTART_BIN) if File.exists?(RESTART_BIN)
end
