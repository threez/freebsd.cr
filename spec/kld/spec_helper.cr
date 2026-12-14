require "../spec_helper"
require "../../src/freebsd/kld"

KLD_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# Runs kldstat(8) and returns its stdout.
def kldstat_cmd(args : Array(String) = [] of String) : String
  output = IO::Memory.new
  status = Process.run("/sbin/kldstat", args, output: output, error: Process::Redirect::Close)
  raise "kldstat #{args.join(' ')} failed" unless status.success?
  output.to_s
end
