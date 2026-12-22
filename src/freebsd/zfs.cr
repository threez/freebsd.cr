# Entry point for ZFS bindings, built on libzfs (the library behind zfs(8)
# and zpool(8), part of the FreeBSD base system).
#
# Provides:
# - `FreeBSD::ZFS.open` / `.list` / `.roots` — find datasets
# - `FreeBSD::ZFS.create` / `.create_volume` / `.snapshot` — create them,
#   with a declarative property DSL (`Properties`)
# - `FreeBSD::ZFS::Filesystem`, `Volume`, `Snapshot` — read properties
#   (`#[]`, `#property`, `#properties`), `#update`, `#inherit`, `#rename`,
#   `#destroy`, `#mount`, `#rollback`, `#clone`, `#promote`, holds,
#   `Snapshot#send` / `ZFS.receive`, and `Filesystem#jail`
# - `FreeBSD::ZFS::Pool` — list pools, read status, properties and the
#   vdev tree, scrub, and create / export / import / destroy pools (with a
#   layout DSL, `PoolSpec`)
# - `FreeBSD::ZFS::Template` — golden-image volumes cloned per machine, with
#   `Volume#dependents` / `#release_dependents` / `#grow_to` / `#wait_device`
#   and `ZFS.parse_size` / `.format_size`
# - `FreeBSD::ZFS.describe` / `.catalogue` — the property catalogue
#
# Property names and values use zfs(8) syntax (`"compression"`, `"10G"`,
# `"lz4"`); libzfs validates them before anything changes and errors carry
# zfs(8)'s own messages (`"cannot create 'tank/a/b': parent does not
# exist"`).
#
# ```
# require "freebsd/zfs"
#
# www = FreeBSD::ZFS.create "tank/www" do
#   mountpoint "/www"
#   compression :zstd
#   quota "10G"
# end
# snap = www.snapshot("before-deploy")
# # … deploy …
# www.rollback(snap) if deploy_failed
# ```
#
# Most operations need root (or `zfs allow` delegation); reading works for
# everyone with access to /dev/zfs.
module FreeBSD::ZFS
  # True when running on a platform with libzfs (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "socket"
require "./sysctl"
require "./mount"
require "./host/swap"
require "./zfs/errors"
require "./zfs/lib_zfs"
require "./zfs/library"
require "./zfs/types"
require "./zfs/properties"
require "./zfs/dataset"
require "./zfs/snapshot"
require "./zfs/template"
require "./zfs/api"
require "./zfs/pool"
require "./zfs/pool_spec"
require "./zfs/features"
require "./zfs/bookmark"
require "./zfs/program"
require "./zfs/events"
