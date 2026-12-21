# Fixture for spec/services/zfs/launch_spec.cr: starts the ZFS service for
# real as `Sandbox.define` processes (`sandbox false`, as it runs under rc).
# Both processes use a policy that is decided before libzfs is touched, so the
# fixture needs neither root nor a pool; it prints one `key: value` per check.
#
#   zfs    — a configured Policy (prefix tank/vm, only `snapshot` enabled)
#   closed — `Server` without a policy: denies everything
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/services/zfs"

alias ZfsLaunch = FreeBSD::Services::Zfs

FreeBSD::Sandbox.define do
  talks_to :zfs, :closed

  process :zfs do
    sandbox false # libzfs opens /dev/zfs and the zvol nodes by path
    serves ZfsLaunch::Api, with: -> {
      ZfsLaunch::Server.new(ZfsLaunch::Policy.new(prefix: "tank/vm", max_volume_size: "1G", max_datasets: 2,
        operations: [ZfsLaunch::Policy::Op::Snapshot]))
    }
  end

  process :closed do
    sandbox false
    serves ZfsLaunch::Api, with: ZfsLaunch::Server
  end
end

private def check(label : String, &)
  yield
  puts "#{label}: no error"
rescue ex : ZfsLaunch::Api::Denied
  puts "#{label}: denied #{ex.reason}"
rescue ex : ZfsLaunch::Api::Invalid
  puts "#{label}: invalid #{ex.reason}"
end

zfs = FreeBSD::Sandbox.zfs
closed = FreeBSD::Sandbox.closed
check("destroy") { zfs.destroy("tank/vm/a") }
check("outside") { zfs.snapshot("tank/other/a", "s") }
check("escape") { zfs.snapshot("tank/vm/../other", "s") }
check("list") { zfs.list("") }
check("closed list") { closed.list("") }
check("closed snapshot") { closed.snapshot("tank/vm/a", "s") }
STDOUT.flush
