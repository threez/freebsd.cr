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
  it_on_capsicum "reaches a process that is not restartable, over a new edge after every restart" do
    bin = File.tempname("privsep_restart_peer", "")
    begin
      build = Process.run(CRYSTAL_BIN, ["build", File.join(__DIR__, "fixtures", "restart_peer.cr"), "-o", bin] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      build.success?.should be_true
      output = IO::Memory.new
      error = IO::Memory.new
      status = Process.run(bin, output: output, error: error)
      status.exit_code.should eq(0), error.to_s
      output.to_s.should contain("visit=1 capmode=true")
      output.to_s.should contain("exit code=3 restart=true")
      output.to_s.should contain("visit=2 capmode=true") # the store counted on: it kept running
      error.to_s.should_not contain("shutting down process group")
    ensure
      File.delete(bin) if File.exists?(bin)
    end
  end

  it_on_capsicum "runs plain code in a sandboxed child that talks to main" do
    status, output, err = run_restart("plain")
    status.exit_code.should eq(0), err
    output.should contain("attempt=1 process=web capmode=true pid_differs=true")
    output.should contain("main capmode=true") # main stays sandboxed: the spawner does the exec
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

  it_on_capsicum "keeps main sandboxed and unprivileged while the spawner restarts a root-opened process" do
    pending!("requires root") unless LibC.getuid == 0
    bin = File.tempname("privsep_restart_root", "")
    key = File.tempname("privsep_restart_key", "")
    begin
      build = Process.run(CRYSTAL_BIN, ["build", File.join(__DIR__, "fixtures", "restart_root.cr"), "-o", bin] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      build.success?.should be_true
      File.write(key, "k")
      File.chmod(key, 0o600) # root-only: only the spawner's rights can open it
      File.chmod(bin, 0o755)
      output = IO::Memory.new
      error = IO::Memory.new
      status = Process.run(bin, output: output, error: error, env: {"FIXTURE_KEY" => key})
      status.exit_code.should eq(0), error.to_s
      nobody = `id -u nobody`.to_i
      output.to_s.should contain("attempt=1 uid=#{nobody} opened=true")
      output.to_s.should contain("attempt=2 uid=#{nobody} opened=true")
      output.to_s.should contain("main uid=#{nobody} capmode=true")
    ensure
      File.delete(bin) if File.exists?(bin)
      File.delete(key) if File.exists?(key)
    end
  end

  it_on_capsicum "makes the spawner refuse a restart while the process runs and before the backoff passed" do
    status, output, err = run_restart("abuse")
    status.exit_code.should eq(0), err
    output.should contain("abuse running: spawner refused: the process still runs")
    output.should contain("abuse too-soon: spawner refused: restarted too soon")
  end

  it_on_capsicum "reaps every restarted process (no zombies under the spawner)" do
    run_restart("plain") # builds the fixture
    process = Process.new(RESTART_BIN, ["stay"], output: Process::Redirect::Pipe, error: Process::Redirect::Inherit)
    begin
      process.output.gets.to_s.should contain("attempt=1")
      process.output.gets.should eq("ready")
      title = File.basename(RESTART_BIN)
      3.times do |round|
        Process.run("pkill", ["-KILL", "-f", "#{title}: web"])
        process.output.gets.to_s.should contain("attempt=#{round + 2}") # started again
      end
      sleep 500.milliseconds
      found = IO::Memory.new
      Process.run("pgrep", ["-f", "#{title}: spawner"], output: found) # (no shell: it would match itself)
      spawner = found.to_s.lines.first?.to_s.strip
      spawner.should_not be_empty
      listing = IO::Memory.new
      Process.run("ps", ["-ax", "-o", "ppid=", "-o", "stat="], output: listing)
      zombies = listing.to_s.lines.count { |line| (cols = line.split).size == 2 && cols[0] == spawner && cols[1].starts_with?('Z') }
      zombies.should eq(0)
    ensure
      process.terminate rescue nil
      process.wait rescue nil
    end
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
