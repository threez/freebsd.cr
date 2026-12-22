# Boots an installer ISO in a UEFI guest with a VNC console and a disk,
# then waits for the guest and restarts it when it reboots (like
# vm-bhyve's loop). Must run as root with vmm.ko and bhyve-firmware.
#
#   truncate -s 20G /vm/test.img
#   crystal run examples/bhyve/install.cr -- test /vm/test.img /iso/FreeBSD-15.1-RELEASE-amd64-disc1.iso
#   then connect a VNC viewer to 127.0.0.1:5900
require "../../src/freebsd/bhyve/all"

name, disk, iso = ARGV[0]?, ARGV[1]?, ARGV[2]?
abort "usage: install <name> <disk.img> [installer.iso]" unless name && disk

spec = FreeBSD::Bhyve.spec(name) do
  cpus 2
  memory "2G"
  uefi
  disk disk
  cdrom iso if iso
  network :slirp, hostfwd: ["tcp::2222-:22"]
  framebuffer vnc: "127.0.0.1:5900"
  console :stdio
  vmexit_on_hlt
end
puts spec

loop do
  guest = FreeBSD::Bhyve.start(spec, input: STDIN, output: STDOUT)
  reason = guest.wait
  puts "#{name}: #{reason}"
  guest.destroy
  break unless reason.rebooted?
end
