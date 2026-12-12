require "../spec_helper"

# Root-only end-to-end checks for privsep graphs (they self-skip otherwise;
# CI runs the specs as root in a FreeBSD VM).
#
# Threat model of `harden`: a compromised process running as the *same
# unprivileged uid* must not be able to ptrace (and so read the memory of) a
# hardened process. Root is deliberately not stopped: the kernel lets
# PRIV_DEBUG_DENIED override P2_NOTRACE (kern_prot.c, p_candebug).

# Try `truss -p pid` (optionally as another user) for one second. True if it
# attached. `timeout` ends truss itself (SIGTERM makes truss detach cleanly,
# -k KILLs it otherwise, and the kernel detaches the tracees of a dead
# tracer), so no tracer can outlive the probe and leave the target stopped.
private def truss_attaches?(pid : String, as_user : String? = nil) : Bool
  probe = "/usr/bin/timeout -k 2 1 /usr/bin/truss -o /dev/null -p #{pid}"
  stderr = IO::Memory.new
  status = if as_user
             Process.run("/usr/bin/su", ["-m", as_user, "-c", probe], error: stderr)
           else
             Process.run("/bin/sh", ["-c", probe], error: stderr)
           end
  return false if stderr.to_s.includes?("Cannot attach")
  # timeout's exit status when it had to stop a still-attached truss
  return true if status.exit_code == 124
  raise "truss probe of #{pid} ended unexpectedly (#{status}): #{stderr}"
end

private def build_fixture(name : String) : String
  bin = File.tempname("privsep_#{name}", "")
  build = Process.run(CRYSTAL_BIN, ["build", File.join(__DIR__, "fixtures", "#{name}.cr"), "-o", bin] + CRYSTAL_BUILD_FLAGS,
    output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
  raise "fixture #{name} build failed" unless build.success?
  File.chmod(bin, 0o755)
  bin
end

# Read the fixture's stdout up to its "ready" line.
private def read_until_ready(process : Process) : Array(String)
  lines = [] of String
  while line = process.output.gets
    lines << line
    break if line == "ready"
  end
  lines
end

private def pid_of(lines : Array(String), name : String) : String
  lines.find!(&.starts_with?("pids ")).split(' ').find!(&.starts_with?("#{name}=")).lchop("#{name}=")
end

describe "privsep process graph (root)" do
  it_on_capsicum "drops privileges per process after opening root-only resources" do
    pending!("requires root") unless LibC.getuid == 0

    bin = build_fixture("graph_root")
    key = File.tempname("privsep_root_key", "")
    begin
      File.write(key, "\x01\x02\x03\x04")
      File.chmod(key, 0o600) # root-only: kms must open it before the drop

      process = Process.new(bin, input: Process::Redirect::Pipe, output: Process::Redirect::Pipe,
        error: Process::Redirect::Inherit, env: {"FIXTURE_KEY" => key})
      lines = read_until_ready(process)
      output = lines.join('\n')
      nobody = `id -u nobody`.strip

      output.should contain("kms-info uid=#{nobody} ")
      output.should contain("locked=true") # root may always mlock
      output.should contain("traced_off=true")
      output.should contain("key=01020304")
      output.should contain("main-uid 0")

      # harden does not (and cannot) stop root: PRIV_DEBUG_DENIED overrides it.
      truss_attaches?(pid_of(lines, "kms")).should be_true

      process.input.close
      process.output.gets_to_end.should contain("done")
      process.wait.success?.should be_true
    ensure
      File.delete(bin) if File.exists?(bin)
      File.delete(key) if File.exists?(key)
    end
  end

  it_on_capsicum "stops a same-uid process from ptracing hardened children" do
    pending!("requires root") unless LibC.getuid == 0
    # The probe relies on unprivileged debugging being allowed at all (the
    # FreeBSD default); otherwise nothing is attachable and the test is moot.
    unless `/sbin/sysctl -n security.bsd.unprivileged_proc_debug`.strip == "1"
      pending!("security.bsd.unprivileged_proc_debug=0: nothing is attachable")
    end

    # The whole graph runs as nobody *without* setuid (su execs the binary,
    # which clears P_SUGID), so harden is the only barrier between processes
    # of the same uid — the threat model.
    bin = build_fixture("graph")
    key = File.tempname("privsep_probe_key", "")
    begin
      File.write(key, "\x01\x02\x03\x04")
      File.chmod(key, 0o644)

      process = Process.new("/usr/bin/su", ["-m", "nobody", "-c", "exec #{bin} wait"],
        input: Process::Redirect::Pipe, output: Process::Redirect::Pipe,
        error: Process::Redirect::Inherit, env: {"FIXTURE_KEY" => key})
      lines = read_until_ready(process)

      truss_attaches?(pid_of(lines, "main"), as_user: "nobody").should be_true    # control: not hardened
      truss_attaches?(pid_of(lines, "engine"), as_user: "nobody").should be_false # hardened child
      truss_attaches?(pid_of(lines, "kms"), as_user: "nobody").should be_false    # hardened child

      process.input.close
      process.output.gets_to_end.should contain("done")
      process.wait.success?.should be_true
    ensure
      File.delete(bin) if File.exists?(bin)
      File.delete(key) if File.exists?(key)
    end
  end
end
