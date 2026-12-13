require "../spec_helper"
require "../../src/freebsd/pf"

# Root (CI) runs load pf.ko and exercise the kernel; other runs only check
# what works without /dev/pf (parsing, the DSL, printing, struct layouts).
#
# The root specs never touch the main rule set: rules go into anchors the
# main rule set does not call, so they are never evaluated and cannot cut
# the CI VM's network. Only the traffic spec calls one, for lo1 only.
PF_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# The anchor (below which all test anchors live) of this run.
PF_TEST_ANCHOR = "crpf_#{Process.pid}"

PF_CMD_PATHS = {"pfctl" => "/sbin/pfctl", "kldload" => "/sbin/kldload", "kldstat" => "/sbin/kldstat",
                "ifconfig" => "/sbin/ifconfig", "sh" => "/bin/sh", "nc" => "/usr/bin/nc"}

# Runs a command (pfctl(8) …) and returns its stdout; raises on failure.
def pfcmd(*args : String, input : String? = nil) : String
  output = IO::Memory.new
  error = IO::Memory.new
  status = Process.run(PF_CMD_PATHS.fetch(args[0], args[0]), args[1..].to_a,
    input: input ? IO::Memory.new(input) : Process::Redirect::Close, output: output, error: error)
  raise "#{args.join(' ')} failed: #{error}#{output}" unless status.success?
  output.to_s
end

PF_SPEC_PID = Process.pid

if PF_ROOT
  Process.run("/sbin/kldload", ["-n", "pf"])
  Spec.after_suite do
    next unless Process.pid == PF_SPEC_PID
    # The anchor may be gone already when every spec cleaned up after itself.
    paths = FreeBSD::PF.anchor?(PF_TEST_ANCHOR) ? FreeBSD::PF.anchor_paths(PF_TEST_ANCHOR) : [] of String
    paths.reverse_each do |path|
      FreeBSD::PF.flush(path, tables: true) rescue nil
    end
    FreeBSD::PF.flush(PF_TEST_ANCHOR, tables: true) rescue nil
  end
end

# A fresh anchor path below the run's test anchor.
def test_anchor(tag : String) : String
  "#{PF_TEST_ANCHOR}/#{tag}_#{Random.rand(1_000_000)}"
end

# The rules of a pf.conf snippet loaded by pfctl into `anchor`, as this
# library reads them back.
def pfctl_rules(anchor : String, conf : String) : Array(FreeBSD::PF::Rule)
  pfcmd("pfctl", "-a", anchor, "-f", "-", input: conf)
  FreeBSD::PF.rules(anchor)
end
