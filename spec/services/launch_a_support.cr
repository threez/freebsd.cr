# ameba:disable Lint/SpecFilename
require "../spec_helper"
require "file_utils"

# Shared by the launch specs of the archive, release and unbound services:
# building and running a fixture from spec/services/fixtures, and a private
# socket directory for `Privsep::Daemon`. Everything lives in `LaunchA` (all
# spec files compile into one binary).
module LaunchA
  record Result, status : Process::Status, stdout : String, stderr : String

  BINS = {} of String => String

  # Builds spec/services/fixtures/*name* (once per name) and runs it with *env*.
  def self.fixture(name : String, env : Hash(String, String) = {} of String => String) : Result
    bin = (BINS[name] ||= begin
      path = File.tempname("svc_launch_#{File.basename(name, ".cr")}", "")
      errors = IO::Memory.new
      build = Process.run(CRYSTAL_BIN, ["build", File.join(__DIR__, "fixtures", name), "-o", path] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Close, error: errors)
      raise "fixture #{name} did not build:\n#{errors}" unless build.success?
      path
    end)
    stdout = IO::Memory.new
    stderr = IO::Memory.new
    status = Process.run(bin, env: env, output: stdout, error: stderr)
    Result.new(status, stdout.to_s, stderr.to_s)
  end

  # A private (0700, ours) directory for a daemon socket, removed after the block.
  def self.socket_dir(&)
    dir = File.join(Dir.tempdir, "svc-launch-#{Random::Secure.hex(6)}")
    Dir.mkdir(dir, 0o700)
    File.chmod(dir, 0o700)
    begin
      yield dir
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  # An unlinked scratch file holding *bytes*, positioned at 0.
  def self.scratch(bytes : Bytes? = nil) : File
    file = File.tempfile("svc-launch")
    file.delete
    if bytes
      file.write(bytes)
      file.flush
      file.rewind
    end
    file
  end
end

Spec.after_suite do
  LaunchA::BINS.each_value { |path| File.delete?(path) }
end
