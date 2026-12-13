require "../spec_helper"
require "../../src/freebsd/bhyve"

# Root (CI) runs load vmm.ko and start real guests (the CI VM exposes
# nested AMD-V/VT-x); other runs check the DSL against bhyve(8)'s own
# parser (`config.dump`, which works without root).
BHYVE_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

if BHYVE_ROOT
  Process.run("/sbin/kldload", ["-n", "vmm"])
end

# A VM name unique to this run.
def test_vm(tag : String) : String
  "crbhyve_#{Process.pid}_#{tag}"
end

# bhyve(8)'s own expansion of its arguments into configuration variables
# (`-o config.dump=true` prints them and exits without starting a VM).
def bhyve_dump(args : Array(String)) : Hash(String, String)
  output = IO::Memory.new
  error = IO::Memory.new
  Process.run(FreeBSD::Bhyve::BHYVE, args.insert(-2, "-o").insert(-2, "config.dump=true"), output: output, error: error)
  raise "bhyve config.dump failed: #{error}" if output.empty?
  output.to_s.lines.to_h { |line| key, _, value = line.partition('='); {key, value} }.reject("config.dump")
end

# Waits for a guest's bhyve to exit, failing (instead of hanging the suite)
# after `timeout`.
def finished(guest : FreeBSD::Bhyve::Guest, timeout : Time::Span = 60.seconds) : FreeBSD::Bhyve::ExitReason
  guest.wait(timeout) || begin
    guest.kill rescue nil
    fail "bhyve #{guest.name} still runs after #{timeout}: #{guest.error_output}"
  end
end
