require "../spec_helper"
require "file_utils"
require "../../src/freebsd/mount"
require "../../src/freebsd/jail/all"

# Root (CI) runs mount and unmount below fresh temporary directories only;
# other runs list mounts and check specs.
MOUNT_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# A fresh directory, removed afterwards with everything still mounted below
# it unmounted first.
def with_mount_dir(tag : String, &)
  dir = File.join(Dir.tempdir, "crspec_mount_#{tag}_#{Process.pid}_#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    FreeBSD::Mount.all.select(&.path.starts_with?(dir)).reverse_each do |mount|
      FreeBSD::Mount.unmount(mount.path, force: true) rescue nil
    end
    FileUtils.rm_rf(dir)
  end
end
