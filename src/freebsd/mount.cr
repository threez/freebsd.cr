# Entry point for mounting filesystems: nmount(2), unmount(2) and
# getfsstat(2), with constructors for the filesystems jails and VMs use
# (nullfs, tmpfs, devfs, procfs, fdescfs) and any other by name.
#
# Provides:
# - `FreeBSD::Mount.nullfs` / `.tmpfs` / `.devfs` / `.procfs` / `.fdescfs` /
#   `.mount` — mount, with a block for options (`Spec`)
# - `FreeBSD::Mount.all` / `.find` / `.of` — what is mounted (`MountPoint`)
# - `FreeBSD::Mount.unmount` / `MountPoint#unmount` / `#remount`
# - `FreeBSD::Mount.with` — mounted for the length of a block
#
# ```
# require "freebsd/mount"
#
# src = FreeBSD::Mount.nullfs("/usr/src", "/jails/build/usr/src", read_only: true)
# FreeBSD::Mount.tmpfs("/jails/build/tmp", size: "1g", mode: 0o1777)
# FreeBSD::Mount.devfs("/jails/build/dev", ruleset: 4)
# FreeBSD::Mount.all.select(&.path.starts_with?("/jails/build"))
# src.unmount
# ```
#
# Mounting needs root (or `vfs.usermount` for some filesystems); listing
# works for everyone.
module FreeBSD::Mount
  # True when running on a platform with nmount(2) (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./mount/errors"
require "./mount/lib_mount"
require "./mount/mount_point"
require "./mount/spec"
require "./mount/api"
