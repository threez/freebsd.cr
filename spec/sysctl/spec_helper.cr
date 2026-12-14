require "../spec_helper"
require "../../src/freebsd/sysctl"

SYSCTL_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# Runs sysctl(8) and returns its stdout.
def sysctl_cmd(*args : String) : String
  output = IO::Memory.new
  status = Process.run("/sbin/sysctl", args.to_a, output: output, error: Process::Redirect::Close)
  raise "sysctl #{args.join(' ')} failed" unless status.success?
  output.to_s
end
