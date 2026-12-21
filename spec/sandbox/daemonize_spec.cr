require "../spec_helper"
require "file_utils"

# The `daemonize` directive detaches before the runtime starts, so it is
# tested with a program built from a generated source (the directive takes
# string literals).
describe "Sandbox.define daemonize" do
  it_on_capsicum "detaches, writes the pidfile and the log, and hides its flag from ARGV" do
    source = File.join(__DIR__, "fixtures", "daemonize_gen_#{Process.pid}.cr")
    dir = File.tempname("daemonize", "")
    Dir.mkdir_p(dir)
    begin
      bin = File.join(dir, "d")
      pidfile = File.join(dir, "d.pid")
      log = File.join(dir, "d.log")
      File.write(source, <<-CR)
        require "../../../src/freebsd/sandbox"
        FreeBSD::Sandbox.define do
          daemonize pidfile: #{pidfile.inspect}, log: #{log.inspect}
        end
        puts "args=\#{ARGV}"
        STDOUT.flush
        sleep 300.milliseconds
        CR
      build = Process.run(CRYSTAL_BIN, ["build", source, "-o", bin] + CRYSTAL_BUILD_FLAGS,
        output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
      build.success?.should be_true

      # Without the flag the program stays in the foreground.
      plain = IO::Memory.new
      Process.run(bin, ["a"], output: plain)
      plain.to_s.should contain("args=[\"a\"]")
      File.exists?(pidfile).should be_false

      started = Time.instant
      Process.run(bin, ["--daemonize", "a", "b"]).success?.should be_true
      (Time.instant - started).should be < 5.seconds
      # The parent returned only once the pidfile existed.
      pid = File.read(pidfile).to_i
      pid.should be > 1
      pid.should_not eq(Process.pid)
      sleep 600.milliseconds
      File.read(log).should eq("args=[\"a\", \"b\"]\n")
    ensure
      FileUtils.rm_rf(dir)
      File.delete?(source)
    end
  end
end
