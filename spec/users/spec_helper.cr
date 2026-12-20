require "../spec_helper"
require "file_utils"
require "../../src/freebsd/users"
require "../../src/freebsd/capsicum"

USERS_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

USERS_MASTER = <<-TXT
  root:*:0:0::0:0:Charlie &:/root:/bin/csh
  daemon:*:1:1::0:0:Owner of many system processes:/root:/usr/sbin/nologin
  nobody:*:65534:65534::0:0:Unprivileged user:/nonexistent:/usr/sbin/nologin

  TXT

USERS_GROUP = <<-TXT
  wheel:*:0:root
  daemon:*:1:
  operator:*:5:root
  nogroup:*:65533:
  nobody:*:65534:

  TXT

# Builds a throw-away root with etc/master.passwd (mode 0600) and
# etc/group, runs the block with its `Database` and path, and removes it.
# The databases are rebuilt with pwd_mkdb(8) on first use, so nothing here
# touches the real /etc, with or without root.
def with_users_root(master : String = USERS_MASTER, group : String = USERS_GROUP, &)
  dir = File.tempname("crusers")
  Dir.mkdir_p(File.join(dir, "etc"))
  begin
    File.write(File.join(dir, "etc/master.passwd"), master, perm: 0o600)
    File.write(File.join(dir, "etc/group"), group)
    yield FreeBSD::Users::Database.new(dir), dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

# `pw -R <root> ...` output, the reference implementation, for
# cross-checking what we wrote.
def pw_cmd(root : String, args : Array(String)) : String
  output = IO::Memory.new
  status = Process.run("/usr/sbin/pw", ["-R", root] + args, output: output, error: Process::Redirect::Close)
  raise "pw #{args.join(' ')} failed" unless status.success?
  output.to_s.chomp
end

# Runs the block in a pdfork'ed child (process-wide changes such as
# setloginclass(2) stay there) and returns its exit code; the block
# returns 0 for success.
def users_in_child(& : -> Int32) : Int32?
  FreeBSD::Capsicum.pdfork do
    yield
  rescue ex
    STDERR.puts ex.inspect
    99
  end.wait.try(&.exit_code)
end
