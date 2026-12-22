require "../spec_helper"
require "../../src/freebsd/bhyve/all"

# Root (CI) runs load vmm.ko and start real guests; other runs check the
# DSL against bhyve(8)'s own parser (`config.dump`, which works without
# root).
BHYVE_AS_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# vmm.ko loads, and VMs run, only with hardware virtualization. Not every
# GitHub runner exposes it to the CI VM (nested AMD-V/VT-x), so the guest
# specs check that a VM can really be created and are pending otherwise.
def bhyve_usable? : Bool
  return false unless BHYVE_AS_ROOT
  Process.run("/sbin/kldload", ["-n", "vmm"])
  return false unless FreeBSD::Bhyve.available?
  FreeBSD::Bhyve::VM.create("crbhyve_probe_#{Process.pid}").destroy
  true
rescue FreeBSD::Bhyve::Error
  false
end

BHYVE_ROOT = bhyve_usable?
BHYVE_SKIP = BHYVE_AS_ROOT ? "no hardware virtualization here (vmm.ko cannot run VMs)" : "requires root"

if BHYVE_AS_ROOT && !BHYVE_ROOT
  STDERR.puts "WARNING: #{BHYVE_SKIP}; the bhyve guest specs are pending on this machine"
end

# Specs that run guest code can be switched off where VMs can be created
# but guests are not reliable, e.g. CI on hosts whose nested VT-x freezes
# the CI VM (`BHYVE_SPEC_GUESTS=skip`, with the reason in
# `BHYVE_SPEC_GUESTS_REASON`).
BHYVE_GUESTS      = BHYVE_ROOT && ENV["BHYVE_SPEC_GUESTS"]? != "skip"
BHYVE_GUESTS_SKIP = BHYVE_ROOT ? (ENV["BHYVE_SPEC_GUESTS_REASON"]? || "guest specs switched off") : BHYVE_SKIP

if BHYVE_ROOT && !BHYVE_GUESTS
  STDERR.puts "WARNING: #{BHYVE_GUESTS_SKIP}; the bhyve guest specs are pending"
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
