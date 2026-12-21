require "../spec_helper"
require "file_utils"
require "../../src/freebsd/mac"
require "../../src/freebsd/jail/all"

# Root (CI) runs load the policy modules and change rules, always undoing
# them; other runs check parsing and read what is there.
MAC_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# Runs a command as `nobody` (chroot -u, without changing the root) and
# returns its exit code and output.
def as_nobody(*command : String) : {Int32, String}
  output = IO::Memory.new
  status = Process.run("/usr/sbin/chroot", ["-u", "nobody", "-g", "nobody", "/"] + command.to_a,
    output: output, error: output)
  {status.exit_code, output.to_s}
end
