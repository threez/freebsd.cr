# Creates a dataset with the property DSL, snapshots it, changes data and
# rolls back, then cleans up. Must run as root; pass a parent dataset.
#
#   crystal run -D without_mt examples/zfs/snapshot_and_rollback.cr -- zroot/tmp
require "../../src/freebsd/zfs"

parent = ARGV.first? || abort "usage: snapshot_and_rollback <parent dataset>"
name = "#{parent}/crystal_example_#{Process.pid}"

fs = FreeBSD::ZFS.create name do
  compression :lz4
  atime false
  quota "100M"
  user "com.example:purpose", "demo"
end

begin
  dir = fs.mounted_at || abort "#{name} is not mounted"
  puts "created #{fs} at #{dir} (compression=#{fs["compression"]}, quota=#{fs["quota"]})"

  File.write(File.join(dir, "config"), "good")
  snap = fs.snapshot("known-good")
  puts "snapshot #{snap} taken at #{snap.created_at}"

  File.write(File.join(dir, "config"), "broken")
  puts "config now: #{File.read(File.join(dir, "config"))}"

  fs.rollback(snap)
  puts "after rollback: #{File.read(File.join(dir, "config"))}"
ensure
  fs.destroy(recursive: true)
  puts "destroyed #{name}"
end
