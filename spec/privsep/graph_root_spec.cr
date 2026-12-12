require "../spec_helper"

# Root-only end-to-end checks for a privsep graph (they self-skip otherwise;
# CI runs the specs as root in a FreeBSD VM):
#
# * a `process` drops to its own user after opening a root-only resource;
# * `harden` (default in children) makes the child un-ptrace-able, while the
#   unhardened main stays attachable (control);
# * `Privsep::Secret` is mlock'd (root may always lock).
private def truss_attaches?(pid : String) : Bool
  stderr = IO::Memory.new
  truss = Process.new("truss", ["-p", pid], output: Process::Redirect::Close, error: stderr)
  sleep 500.milliseconds
  if truss.terminated?
    truss.wait
    raise "truss failed unexpectedly: #{stderr}" unless stderr.to_s.includes?("Cannot attach")
    false
  else
    truss.terminate
    truss.wait
    true
  end
end

describe "privsep process graph (root)" do
  it_on_capsicum "drops privileges per process and blocks ptrace on hardened children" do
    next unless LibC.getuid == 0

    fixture = File.join(__DIR__, "fixtures", "graph_root.cr")
    bin = File.tempname("privsep_graph_root", "")
    key = File.tempname("privsep_root_key", "")
    begin
      build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", bin] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      build.success?.should be_true
      File.write(key, "\x01\x02\x03\x04")
      File.chmod(key, 0o600) # root-only: kms must open it before the drop

      process = Process.new(bin, input: Process::Redirect::Pipe, output: Process::Redirect::Pipe,
        error: Process::Redirect::Inherit, env: {"FIXTURE_KEY" => key})
      lines = [] of String
      while line = process.output.gets
        lines << line
        break if line == "ready"
      end
      output = lines.join('\n')
      nobody = `id -u nobody`.strip

      output.should contain("kms-info uid=#{nobody} ")
      output.should contain("locked=true")
      output.should contain("traced_off=true")
      output.should contain("key=01020304")
      output.should contain("main-uid 0")

      pids = lines.find!(&.starts_with?("pids ")).split(' ')
      main_pid = pids[1].lchop("main=")
      kms_pid = pids[2].lchop("kms=")

      truss_attaches?(kms_pid).should be_false # hardened child
      truss_attaches?(main_pid).should be_true # control: main is not hardened

      process.input.close
      process.output.gets_to_end.should contain("done")
      process.wait.success?.should be_true
    ensure
      File.delete(bin) if File.exists?(bin)
      File.delete(key) if File.exists?(key)
    end
  end
end
