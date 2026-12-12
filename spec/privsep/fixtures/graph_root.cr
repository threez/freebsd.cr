# Fixture for spec/privsep/graph_root_spec.cr (runs only as root, e.g. in CI):
# privilege drop and hardening inside a privsep graph.
#
#   main (stays root, not hardened: the ptrace control) --talks_to--> kms
#
# kms opens a root-only key file *before* dropping to `nobody` (chrooted to
# /var/empty), keeps it in a Privsep::Secret, and is hardened by default.
# main prints the facts the spec checks, then waits until stdin closes so the
# spec can try to ptrace both processes.
require "../../../src/freebsd/sandbox"

FreeBSD::Privsep.service RootKMS do
  rpc info, returns: String
  rpc pid, returns: Int64
end

class RootKMSHandler < RootKMS::Handler
  @key : FreeBSD::Privsep::Secret

  def initialize
    @key = FreeBSD::Privsep::Secret.read(FreeBSD::Sandbox::Processes::Kms.keyfile, 4)
  end

  def info : String
    "uid=#{LibC.getuid} gid=#{LibC.getgid} locked=#{@key.locked?} " \
    "traced_off=#{FreeBSD::Privsep.trace_disabled?} key=#{@key.use(&.hexstring)}"
  end

  def pid : Int64
    Process.pid.to_i64
  end
end

FreeBSD::Sandbox.define do
  talks_to :kms

  process :kms do
    serves RootKMS, with: RootKMSHandler
    open("keyfile", File, rights: [:read, :fstat]) { File.open(ENV["FIXTURE_KEY"]) }
    user "nobody", chroot: "/var/empty"
  end
end

kms = FreeBSD::Sandbox.kms
puts "kms-info #{kms.info}"
puts "main-uid #{LibC.getuid}"
puts "pids main=#{Process.pid} kms=#{kms.pid}"
puts "ready"
STDOUT.flush
STDIN.gets # the spec closes stdin when it is done probing
puts "done"
