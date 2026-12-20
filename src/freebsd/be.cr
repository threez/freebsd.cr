# Entry point for ZFS boot environments over libbe(3), like bectl(8).
#
# Provides:
# - `FreeBSD::BE.open` — a `Handle` on a BE root (default: the one the
#   system booted from, e.g. `zroot/ROOT`)
# - `Handle#list` / `#[]?` / `#exists?` — boot environments (`Entry`) with
#   space used, creation time and the active flags (`N`ow, on `R`eboot)
# - `Handle#create` / `#snapshot` — from the active BE, an existing BE or
#   a snapshot, or empty
# - `Handle#activate` / `#deactivate` — permanent or temporary (next boot
#   only)
# - `Handle#mount` / `#unmount` / `#with_mounted` — a BE at a directory,
#   e.g. to patch it or to use it as a jail root
# - `Handle#rename` / `#destroy` / `#export` / `#import`
#
# ```
# require "freebsd/be"
#
# FreeBSD::BE.open do |be|
#   be.list.each { |entry| puts entry } # name, flags, mountpoint, space, created
#   be.create("pre-upgrade")            # clone of the running BE
#   be.activate("pre-upgrade", temporary: true)
# end
# ```
#
# libbe talks to ZFS through /dev/zfs, so everything but name validation
# needs root, and the host must have booted from a ZFS boot environment
# (`zroot/ROOT/<name>`).
module FreeBSD::BE
  # True when running on a platform with libbe (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./be/errors"
require "./be/lib_be"
require "./be/api"
