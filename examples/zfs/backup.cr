# Incremental backups with send/receive: sends the newest snapshot of a
# dataset to a file, incrementally from a previous snapshot if given.
# Must run as root.
#
#   crystal run -D without_mt examples/zfs/backup.cr -- zroot/home /backup/home.zfs [previous-snapshot]
require "../../src/freebsd/zfs"

source, target = ARGV[0]?, ARGV[1]?
abort "usage: backup <dataset> <file> [previous-snapshot]" unless source && target
previous = ARGV[2]?

fs = FreeBSD::ZFS.open(source).as(FreeBSD::ZFS::Container)
snap = fs.snapshot("backup-#{Time.utc.to_s("%Y%m%d%H%M%S")}")
snap.hold("backup") # keep it until the next incremental is taken

File.open(target, "w") do |file|
  snap.send(file, from: previous.try { |prev| "@#{prev}" }, compressed: true)
end
puts "wrote #{snap}#{previous ? " (incremental from @#{previous})" : ""} to #{target} (#{File.size(target)} bytes)"
puts "restore with: zfs receive pool/restore < #{target}"
