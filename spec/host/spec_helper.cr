require "../spec_helper"
require "../../src/freebsd/host"

# Runs a command and returns its stdout.
def host_cmd(command : String, args : Array(String)) : String
  output = IO::Memory.new
  status = Process.run(command, args, output: output, error: Process::Redirect::Close)
  raise "#{command} #{args.join(' ')} failed" unless status.success?
  output.to_s
end

def sysctl_n(name : String) : String
  host_cmd("/sbin/sysctl", ["-n", name]).strip
end

# Spins the CPU for `span` of wall time.
def burn_cpu(span : Time::Span) : Nil
  deadline = Time.instant + span
  x = 0_u64
  while Time.instant < deadline
    10_000.times { |i| x = x &+ i.to_u64 &* 2654435761_u64 }
  end
  raise "unreachable" if x == 1_u64 && x.zero?
end
