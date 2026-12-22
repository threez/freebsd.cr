require "../spec_helper"
require "../../src/freebsd/cpuset"
require "../../src/freebsd/capsicum"
require "../../src/freebsd/jail/all"
require "../../src/freebsd/bhyve/all"

CPUSET_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# Runs the block in a pdfork'ed child (cpuset changes stay there) and
# returns its exit code; the block returns 0 for success.
def in_child(& : -> Int32) : Int32?
  FreeBSD::Capsicum.pdfork do
    yield
  rescue ex
    STDERR.puts ex.inspect
    99
  end.wait.try(&.exit_code)
end
