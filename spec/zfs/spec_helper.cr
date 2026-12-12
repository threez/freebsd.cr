require "../spec_helper"
require "file_utils"
require "../../src/freebsd/zfs"

# Root (CI) runs create a throw-away, file-backed pool for the specs; other
# runs only exercise what works without /dev/zfs access.
ZFS_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

ZFS_TEST_DIR  = "/tmp/crzfs_#{Process.pid}"
ZFS_TEST_POOL = "crzfs#{Process.pid}"

# Runs a zfs(8)/zpool(8) command and returns its stdout (raises on failure),
# used to cross-check the bindings against the reference tools.
# Absolute paths: other specs (privdrop) scrub PATH in this process.
ZCMD_PATHS = {"zfs" => "/sbin/zfs", "zpool" => "/sbin/zpool", "truncate" => "/usr/bin/truncate", "sh" => "/bin/sh"}

def zcmd(*args : String) : String
  output = IO::Memory.new
  error = IO::Memory.new
  status = Process.run(ZCMD_PATHS.fetch(args[0], args[0]), args[1..].to_a, output: output, error: error)
  raise "#{args.join(' ')} failed: #{error}" unless status.success?
  output.to_s
end

# `zfs get -H -p -o value <prop> <dataset>`
def zget(prop : String, dataset : String) : String
  zcmd("zfs", "get", "-H", "-p", "-o", "value", prop, dataset).chomp
end

# Pre-allocates a sparse file to back a test vdev.
def zfs_vdev_file(name : String, size : String = "128m") : String
  Dir.mkdir_p(ZFS_TEST_DIR)
  path = File.join(ZFS_TEST_DIR, name)
  zcmd("truncate", "-s", size, path)
  path
end

ZFS_SPEC_PID = Process.pid

if ZFS_ROOT
  zcmd("zpool", "create", "-f", "-m", "#{ZFS_TEST_DIR}/mnt", ZFS_TEST_POOL, zfs_vdev_file("main.img", "256m"))
  # Not at_exit: the spec runner itself runs from an at_exit handler, and
  # handlers registered later run first.
  Spec.after_suite do
    next unless Process.pid == ZFS_SPEC_PID
    Process.run("/sbin/zpool", ["destroy", "-f", ZFS_TEST_POOL])
    FileUtils.rm_rf(ZFS_TEST_DIR)
  end
end

# A dataset name below the test pool, unique to this run.
def test_dataset(tag : String) : String
  "#{ZFS_TEST_POOL}/#{tag}_#{Random.rand(1_000_000)}"
end

# Creates a filesystem below the test pool and always destroys it (and
# everything below it) afterwards.
def with_test_fs(tag : String, &)
  fs = FreeBSD::ZFS.create(test_dataset(tag))
  begin
    yield fs
  ensure
    if current = FreeBSD::ZFS.open?(fs.name)
      current.destroy(recursive: true, force_unmount: true)
    end
  end
end
