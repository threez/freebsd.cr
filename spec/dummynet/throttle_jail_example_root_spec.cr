require "./spec_helper"
require "../../src/freebsd/net"
require "../../src/freebsd/pf"

# Root-only (CI): builds and runs examples/dummynet/throttle_jail.cr, which
# creates a VNET jail, shapes its traffic with two pipes and pf rules, and
# measures a transfer each way. Checks that the measured rates stay below
# the pipes' bandwidth (an unshaped epair is far faster) and that the
# example leaves no pipe, interface or pf rule behind.
describe "examples/dummynet/throttle_jail.cr (root)" do
  it "throttles a jail's download and upload to the pipes' bandwidth" do
    pending!("requires root") unless DUMMYNET_ROOT
    Process.run("/sbin/kldload", ["-n", "pf"])
    pending!("the main pf rule set is not empty; not touching it") unless FreeBSD::PF.rules("").empty?
    pf_was_running = FreeBSD::PF.running?

    example = File.expand_path("../../examples/dummynet/throttle_jail.cr", __DIR__)
    bin = File.tempname("throttle_jail", "")
    begin
      build = Process.run(CRYSTAL_BIN, ["build", example, "-o", bin] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      build.success?.should be_true

      output = IO::Memory.new
      status = Process.run(bin, ["8", "4"], output: output, error: output)
      text = output.to_s
      puts text
      status.success?.should be_true

      lines = text.lines
      rates = lines.compact_map(&.match(/^(download|upload)\s.* ([\d.]+) Mbit\/s \(pipe (\d+): (\d+) Mbit\/s\)$/))
      rates.size.should eq(2)
      rates.each do |match|
        measured = match[2].to_f
        configured = match[4].to_f
        # Above the link rate means the traffic bypassed the pipe (an
        # unshaped epair is far faster). TCP over a short tail-drop queue
        # gets well below it, so the lower bound is loose.
        measured.should be <= configured * 1.1
        measured.should be >= configured * 0.2
      end

      pipe_lines = lines.compact_map(&.match(/^pipe (\d+): (\d+) packets, \d+ drops$/))
      pipe_lines.size.should eq(2)
      pipe_lines.map(&.[2].to_i).each(&.should(be > 0))

      # Cleaned up: pipes, the epair, the pf rules and pf's state.
      pipe_lines.each { |match| FreeBSD::Dummynet.pipe?(match[1].to_i).should be_nil }
      epair = text.match!(/, (epair\d+a) <-> /)[1]
      FreeBSD::Net.interface?(epair).should be_nil
      FreeBSD::PF.rules("").should be_empty
      FreeBSD::PF.running?.should eq(pf_was_running)
    ensure
      File.delete?(bin)
      File.delete?(bin + ".dwarf")
    end
  end
end
