# Creates a throw-away mirrored pool on two files, shows its layout,
# exports, re-imports and destroys it. Must run as root.
#
#   crystal run -D without_mt examples/zfs/scratch_pool.cr
require "file_utils"
require "../../src/freebsd/zfs"

dir = "/tmp/scratch_pool_#{Process.pid}"
Dir.mkdir_p(dir)
disks = %w[a.img b.img].map do |file|
  File.join(dir, file).tap { |path| File.open(path, "w", &.truncate(128 * 1024 * 1024)) }
end

name = "scratch#{Process.pid}"
pool = FreeBSD::ZFS::Pool.create name do
  mirror disks[0], disks[1]
  mountpoint "#{dir}/mnt"
  filesystem { compression :zstd }
end

begin
  puts "#{pool.name}: #{pool.health}"
  pool.vdevs.children.each do |vdev|
    puts "  #{vdev.name}: #{vdev.leaves.map(&.name).join(", ")}"
  end
  guid = pool.guid
  pool.export
  puts "exported; importable: #{FreeBSD::ZFS::Pool.importable([dir]).map(&.name)}"
  pool = FreeBSD::ZFS::Pool.import(guid, [dir], trusted: true)
  puts "imported again: #{pool.name} mounted at #{pool.root.mounted_at}"
ensure
  pool.destroy unless pool.closed?
  FileUtils.rm_rf(dir)
  puts "destroyed"
end
