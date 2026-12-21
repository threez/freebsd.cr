# Fixture for spec/sandbox/jail_root_spec.cr (runs only as root, e.g. in CI):
# the `jail` directive in the main process and in a privsep child.
#
#   main  (jail <base>_main, stays root)  --talks_to-->  worker
#   worker (jail <base>_worker, drops to nobody, serves JailInfo)
#
# Both jails are created with owning descriptors, so they disappear when the
# processes exit. main prints what each process sees, then waits until stdin
# closes so the spec can inspect the jails while they exist.
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/jail/all"

BASE = ENV["FIXTURE_JAIL"]

FreeBSD::Privsep.service JailInfo do
  rpc info, returns: String
end

class JailInfoHandler < JailInfo::Handler
  def info : String
    "host=#{System.hostname} uid=#{LibC.getuid}"
  end
end

FreeBSD::Sandbox.define do
  talks_to :worker
  jail "#{BASE}_main" do
    path "/"
    hostname "main.jail"
  end

  process :worker do
    serves JailInfo, with: JailInfoHandler
    jail "#{BASE}_worker" do
      path "/"
      hostname "worker.jail"
      ip4 :disable
    end
    user "nobody"
  end
end

puts "main host=#{System.hostname} uid=#{LibC.getuid}"
puts "worker #{FreeBSD::Sandbox.worker.info}"
puts "ready"
STDOUT.flush
STDIN.gets # the spec closes stdin when it is done
puts "done"
