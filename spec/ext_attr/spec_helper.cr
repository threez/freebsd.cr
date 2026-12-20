require "../spec_helper"
require "file_utils"
require "../../src/freebsd/ext_attr"

EXTATTR_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# A fresh directory with a file in it, removed afterwards.
def with_attr_file(&)
  dir = File.join(Dir.tempdir, "crspec_extattr_#{Process.pid}_#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  path = File.join(dir, "file")
  File.write(path, "data")
  begin
    yield path
  ensure
    FileUtils.rm_rf(dir)
  end
end

# Runs a tool of the base system (getextattr(8), lsextattr(8)) to
# cross-check the bindings; returns its stdout.
def extattr_tool(tool : String, args : Array(String)) : String
  output = IO::Memory.new
  status = Process.run("/usr/sbin/#{tool}", args, output: output, error: Process::Redirect::Close)
  raise "#{tool} #{args.join(' ')} failed" unless status.success?
  output.to_s
end
