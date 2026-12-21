require "file_utils"
require "../../spec_helper"

# Builds a fixture of spec/services/fixtures once and runs it. A graph forks
# before the Crystal runtime starts, so the services are launched from a
# built binary (like spec/privsep/graph_spec.cr).
private LAUNCH_BINS = {} of String => String

def launch_fixture(name : String, env : Hash(String, String)) : {Process::Status, String, String}
  bin = LAUNCH_BINS[name]?
  unless bin
    bin = File.tempname("svc_launch_#{name}", "")
    fixture = File.join(__DIR__, "#{name}.cr")
    build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", bin] + CRYSTAL_BUILD_FLAGS,
      output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
    raise "fixture #{name} build failed" unless build.success?
    LAUNCH_BINS[name] = bin
  end
  stdout = IO::Memory.new
  stderr = IO::Memory.new
  status = Process.run(bin, output: stdout, error: stderr, env: env)
  {status, stdout.to_s, stderr.to_s}
end

Spec.after_suite do
  LAUNCH_BINS.each_value { |bin| File.delete(bin) if File.exists?(bin) }
end

# A private directory (mode 0700) for sockets and trees of a launch spec.
def launch_dir(& : String ->)
  dir = File.join(Dir.tempdir, "svc-launch-#{Random::Secure.hex(6)}")
  Dir.mkdir(dir, 0o700)
  File.chmod(dir, 0o700)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end
