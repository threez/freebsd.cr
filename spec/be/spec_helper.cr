require "../spec_helper"
require "file_utils"
require "../../src/freebsd/be"

BE_ROOT_USER = {{ flag?(:freebsd) }} && LibC.getuid == 0

BE_CMD_PATHS = {"zfs" => "/sbin/zfs", "zpool" => "/sbin/zpool", "truncate" => "/usr/bin/truncate", "bectl" => "/sbin/bectl"}

# Runs zfs(8), zpool(8) or bectl(8) (absolute paths: other specs scrub
# PATH) and returns stdout; raises on failure.
def be_cmd(*args : String) : String
  output = IO::Memory.new
  error = IO::Memory.new
  status = Process.run(BE_CMD_PATHS.fetch(args[0], args[0]), args[1..].to_a, output: output, error: error)
  raise "#{args.join(' ')} failed: #{error}" unless status.success?
  output.to_s
end

# Builds a file-backed pool laid out like a ZFS root (`<pool>/ROOT/default`
# with `mountpoint=/`, `canmount=noauto`, `<pool>/ROOT` unmounted), yields
# the BE root dataset, the pool name and a scratch directory, and destroys
# everything afterwards.
#
# libbe also insists that the system booted from a ZFS boot environment
# (it reads `/` to find the active one), so on a host with a UFS root, or
# in a jail, `BE.open` fails with `NoPoolError`; `open_be_or_pend` marks
# the example pending then.
def with_be_pool(&)
  pending!("requires root on FreeBSD") unless BE_ROOT_USER
  dir = "/tmp/crbe_#{Process.pid}_#{Random.rand(1_000_000)}"
  pool = "crbe#{Process.pid}x#{Random.rand(1_000_000)}"
  image = File.join(dir, "pool.img")
  begin
    Dir.mkdir_p(File.join(dir, "alt"))
    be_cmd("truncate", "-s", "256m", image)
    be_cmd("zpool", "create", "-f", "-m", "none", "-R", File.join(dir, "alt"), pool, image)
    be_cmd("zfs", "create", "-o", "mountpoint=none", "#{pool}/ROOT")
    be_cmd("zfs", "create", "-o", "mountpoint=/", "-o", "canmount=noauto", "#{pool}/ROOT/default")
    yield "#{pool}/ROOT", pool, dir
  ensure
    # Fails harmlessly when the pool was never created.
    Process.run("/sbin/zpool", ["destroy", "-f", pool], error: Process::Redirect::Close)
    FileUtils.rm_rf(dir)
  end
end

# Opens libbe on *root*, or marks the example pending when this host
# cannot run libbe at all (not booted from ZFS).
def open_be_or_pend(root : String, &)
  handle = begin
    FreeBSD::BE.open(root)
  rescue ex : FreeBSD::BE::NoPoolError
    pending!("libbe unavailable on this host: #{ex.message}")
  end
  begin
    yield handle
  ensure
    handle.close
  end
end
