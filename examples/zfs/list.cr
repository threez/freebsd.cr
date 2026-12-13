# Lists pools and datasets like `zpool list` + `zfs list`.
#
#   crystal run -D without_mt examples/zfs/list.cr
require "../../src/freebsd/zfs"

FreeBSD::ZFS::Pool.all.each do |pool|
  puts "#{pool.name}  #{pool.health}  size #{FreeBSD::ZFS.format_size(pool.size)}  " \
       "free #{FreeBSD::ZFS.format_size(pool.free)}  #{pool.capacity}%"
  pool.vdevs.children.each do |vdev|
    puts "  #{vdev.name} #{vdev.state}"
    vdev.children.each { |leaf| puts "    #{leaf.name} #{leaf.state}" }
  end
end

puts
printf("%-40s %8s %8s %8s  %s\n", "NAME", "USED", "AVAIL", "REFER", "MOUNTPOINT")
FreeBSD::ZFS.list.each do |dataset|
  printf("%-40s %8s %8s %8s  %s\n", dataset.name, dataset["used"], dataset["available"],
    dataset["referenced"], dataset.get("mountpoint") || "-")
end
