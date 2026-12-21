require "../spec_helper"

# `sandbox false` processes, handler factories and `args:` in a Sandbox.define
# graph. Forks before the runtime, so it runs as a built fixture subprocess.
private PRIV_BIN   = File.tempname("privsep_priv", "")
private PRIV_TOKEN = File.tempname("privsep_token", "")

describe "privileged process in a graph" do
  it_on_capsicum "keeps a `sandbox false` process out of capability mode, loudly, and builds handlers from procs and args" do
    unless File.exists?(PRIV_BIN)
      fixture = File.join(__DIR__, "fixtures", "privileged.cr")
      build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", PRIV_BIN] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      raise "fixture build failed" unless build.success?
    end
    File.write(PRIV_TOKEN, "s3cret\n")
    stdout = IO::Memory.new
    stderr = IO::Memory.new
    status = Process.run(PRIV_BIN, output: stdout, error: stderr, env: {"FIXTURE_PATH" => PRIV_TOKEN})
    status.exit_code.should eq(0), stderr.to_s
    out = stdout.to_s
    out.should contain("worker: tag=proc:s3cret capmode=false traced_off=true")
    out.should contain("worker-path: true")
    out.should contain("boxed: tag=args capmode=true traced_off=true")
    out.should contain("boxed-path: false")
    stderr.to_s.should contain("sandbox[worker]: PRIVILEGED PROCESS: capability mode is OFF")
    stderr.to_s.should_not contain("sandbox[boxed]")
  end
end

Spec.after_suite do
  File.delete(PRIV_BIN) if File.exists?(PRIV_BIN)
  File.delete(PRIV_TOKEN) if File.exists?(PRIV_TOKEN)
end
