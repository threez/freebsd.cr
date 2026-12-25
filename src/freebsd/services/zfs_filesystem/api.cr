require "../../privsep"

module FreeBSD::Services::ZfsFilesystem
  # Marker user property on every filesystem and snapshot the service creates; it
  # touches nothing without it.
  MANAGED_PROPERTY = "freebsd.cr:managed"
  # Value of `MANAGED_PROPERTY` (not the one of `Services::Zfs`: the two do not
  # touch each other's datasets).
  MANAGED_VALUE = "zfs-filesystem-service"
  # When a filesystem was moved to the trash, in seconds since the epoch.
  DELETED_PROPERTY = "freebsd.cr:deleted-at"

  # A filesystem of the service. *name* is the short name (below the prefix, or
  # below the trash when *deleted_at* is not 0), *origin* the snapshot it was
  # cloned from (empty: none), *quota*, *used* and *referenced* are bytes,
  # *mountpoint* is empty while it is not mounted.
  record Filesystem, name : String, origin : String, quota : UInt64, used : UInt64, referenced : UInt64,
    mountpoint : String, deleted_at : Int64 do
    include ::FreeBSD::Privsep::Fields
  end

  # Space of the dataset the prefix names, in bytes.
  record Usage, used : UInt64, available : UInt64 do
    include ::FreeBSD::Privsep::Fields
  end

  # The API of the ZFS filesystem service (`FreeBSD::Services::ZfsFilesystem::Api`;
  # its generated `Client` is the typed client). Filesystems are named by one
  # component; where they live is the policy's business. Quotas are zfs(8) size
  # strings (`"20G"`).
  FreeBSD::Privsep.service Api do
    # Clones *template* (`"base-15@v3"`, below the policy's template prefix) to
    # the filesystem *name* with *quota* (empty: the policy's maximum) and
    # mounts it. Returns the mount point.
    rpc clone(template : String, name : String, quota : String), returns: String, timeout: 1.minute
    # Sets the quota (snapshots count towards it).
    rpc set_quota(name : String, quota : String)
    # Snapshots the filesystem as `name@snapshot`.
    rpc snapshot(name : String, snapshot : String), timeout: 1.minute
    # Destroys that snapshot, deferred (`zfs destroy -d`): one that a clone
    # still needs goes away with its last clone.
    rpc destroy_snapshot(name : String, snapshot : String), timeout: 1.minute
    # Promotes the clone (`zfs promote`). Its origin must be a snapshot of
    # another filesystem of the service, not a template.
    rpc promote(name : String), timeout: 1.minute
    # Unmounts the filesystem, moves it to the trash and marks when. `Busy`
    # while something uses it (a running jail). Returns its name in the trash.
    rpc trash(name : String), returns: String, timeout: 1.minute
    # Destroys the filesystem *trashed* (a name `trash` returned) with its
    # snapshots. `Busy`, with nothing destroyed, while a clone needs one of them.
    rpc purge(trashed : String), timeout: 5.minutes
    # The filesystems of the service, those in the trash included.
    rpc list, returns: Array(Filesystem)
    # Space below the prefix.
    rpc usage, returns: Usage

    # The service is not configured (`"unconfigured"`), or the dataset is not the
    # service's (`"unmanaged"`) or no filesystem (`"kind"`).
    error Denied, reason : String, benign: true
    # The request is malformed; *reason* is a fixed text.
    error Invalid, reason : String, benign: true
    # `"quota"` or `"datasets"`.
    error LimitExceeded, limit : String, benign: true
    error NotFound, name : String, benign: true
    error Exists, name : String, benign: true
    error Busy, name : String, benign: true
    # Any other failure; the details stay in the service's log.
    error Failed, operation : String, benign: true
  end
end
