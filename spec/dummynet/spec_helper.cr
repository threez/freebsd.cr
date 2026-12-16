require "../spec_helper"
require "../../src/freebsd/dummynet"

# Root (CI) runs load dummynet.ko (it does not pull in ipfw, so nothing is
# filtered) and configure pipes, queues and schedulers numbered from
# DN_TEST_BASE up; other runs check validation and struct layouts.
DUMMYNET_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

DN_TEST_BASE = 60000

DN_SPEC_PID = Process.pid

if DUMMYNET_ROOT
  Process.run("/sbin/kldload", ["-n", "dummynet"])
  Spec.after_suite do
    next unless Process.pid == DN_SPEC_PID
    FreeBSD::Dummynet.pipes.each { |pipe| FreeBSD::Dummynet.delete_pipe(pipe.number) if pipe.number >= DN_TEST_BASE } rescue nil
    FreeBSD::Dummynet.queues.each { |queue| FreeBSD::Dummynet.delete_queue(queue.number) if queue.number >= DN_TEST_BASE } rescue nil
    FreeBSD::Dummynet.schedulers.each { |sched| FreeBSD::Dummynet.delete_scheduler(sched.number) if sched.number >= DN_TEST_BASE } rescue nil
  end
end

# Runs dnctl(8) and returns its stdout; raises on failure.
def dnctl(*args : String) : String
  output = IO::Memory.new
  error = IO::Memory.new
  status = Process.run("/sbin/dnctl", args.to_a, output: output, error: error)
  raise "dnctl #{args.join(' ')} failed: #{error}#{output}" unless status.success?
  output.to_s
end
