require "../spec_helper"
require "file_utils"
require "../../src/freebsd/procstat"
require "../../src/freebsd/procstat/rctl"

# Root (CI) runs look at other users' processes and jails; other runs look
# at their own processes.
PROCSTAT_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# Starts `sleep` with extra arguments and environment, yields it and kills it.
def with_sleeper(&)
  child = Process.new("/bin/sleep", ["60"], env: {"CRPROCSTAT" => "yes"})
  begin
    # Wait until it has exec'd (comm is "sleep", not the forked copy).
    50.times do
      break if FreeBSD::Procstat.process?(child.pid).try(&.command) == "sleep"
      sleep 0.02.seconds
    end
    yield child
  ensure
    child.terminate rescue nil
    child.wait rescue nil
  end
end
