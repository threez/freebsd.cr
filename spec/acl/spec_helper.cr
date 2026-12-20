require "../spec_helper"
require "file_utils"
require "../../src/freebsd/acl"

ACL_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# A fresh directory with a file in it, removed afterwards.
def with_acl_file(&)
  dir = File.join(Dir.tempdir, "crspec_acl_#{Process.pid}_#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  path = File.join(dir, "file")
  File.write(path, "data")
  begin
    yield path
  ensure
    FileUtils.rm_rf(dir)
  end
end

# Runs getfacl(1), the reference, and returns its stdout.
def getfacl_cmd(args : Array(String)) : String
  output = IO::Memory.new
  status = Process.run("/bin/getfacl", args, output: output, error: Process::Redirect::Close)
  raise "getfacl #{args.join(' ')} failed" unless status.success?
  output.to_s
end

# What getfacl(1) shows for a file without its `# file:` header lines.
def getfacl_entries(path : String, args : Array(String) = [] of String) : Array(String)
  getfacl_cmd(args + [path]).lines.reject(&.starts_with?('#')).map(&.strip)
end
