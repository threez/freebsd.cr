# The ZFS filesystem service: clones of template snapshots as jail roots,
# behind an nvlist-only API. See zfs_filesystem/README.md.
require "./zfs_filesystem/api"
require "./zfs_filesystem/policy"
require "./zfs_filesystem/handler"
