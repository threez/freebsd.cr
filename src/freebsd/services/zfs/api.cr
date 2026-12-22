require "../../privsep"

module FreeBSD::Services::Zfs
  # Marker user property set on every dataset (and snapshot) the service
  # creates; `destroy` and `grow` refuse datasets without it.
  MANAGED_PROPERTY = "freebsd.cr:managed"
  # Set on a template volume: the name of its golden snapshot (what `clone`
  # clones from).
  TEMPLATE_PROPERTY = "freebsd.cr:template"
  # Value of `MANAGED_PROPERTY`.
  MANAGED_VALUE = "zfs-service"
end

module FreeBSD::Services::Zfs
  # One entry of a `list` reply.
  record Entry, kind : String, name : String, managed : Bool do
    include FreeBSD::Privsep::Fields
  end

  # One snapshot in a `snapshots` reply: *name* is the short name (after
  # `@`), *clones* only lists clones inside the configured prefix, and
  # *defer_destroy* marks a snapshot that is destroyed once its last clone
  # is gone.
  record SnapshotInfo, name : String, created : Time, used : UInt64, referenced : UInt64,
    clones : Array(String), defer_destroy : Bool, managed : Bool do
    include FreeBSD::Privsep::Fields
  end

  # Space of a dataset (`usage`), in bytes.
  record Usage, used : UInt64, referenced : UInt64, available : UInt64 do
    include FreeBSD::Privsep::Fields
  end

  # The nvlist API of the ZFS service (`FreeBSD::Services::Zfs::Api`; its
  # generated `Client` is the typed client). Only volumes (zvols) are handled;
  # the service never mounts, sends or receives anything.
  #
  # Sizes are zfs(8) size strings (`"20G"`), parsed by `Policy`. Lists and
  # maps are real `Array` / `Hash` values.
  FreeBSD::Privsep.service Api do
    # Creates the volume *name* (sparse, `volmode=dev`) and its *snapshot*
    # (the golden snapshot). `create_template_from` first fills the device
    # from *image*, a descriptor the client passes (the service opens the
    # zvol itself).
    rpc create_template(name : String, size : String, snapshot : String), timeout: 60.seconds
    rpc create_template_from(name : String, size : String, snapshot : String, image : IO::FileDescriptor), timeout: 30.minutes
    # Clones the template volume *template* to *target*, grown to *size*
    # (empty string: the template's size). Waits for the device node.
    rpc clone(template : String, target : String, size : String), timeout: 60.seconds
    # Snapshots a managed volume as `volume@name`.
    rpc snapshot(volume : String, name : String), timeout: 60.seconds
    # Snapshots a rollback to *snapshot* would destroy that have clones:
    # snapshot name to the names of its clones.
    rpc rollback_blockers(volume : String, snapshot : String), returns: Hash(String, Array(String))
    # Grows a managed volume (never shrinks).
    rpc grow(volume : String, size : String)
    # Destroys a managed volume (with its snapshots) or one snapshot of it.
    rpc destroy(name : String), timeout: 60.seconds
    # Rolls the managed volume back to *snapshot*, destroying the snapshots
    # newer than it (`zfs rollback -r`). `Busy`, with nothing destroyed, when one
    # of them has clones (see `rollback_blockers`).
    rpc rollback(volume : String, snapshot : String), timeout: 60.seconds
    # Promotes the managed clone *volume* (`zfs promote`): the origin
    # snapshot and the older ones move to it. Its origin volume must be
    # managed and below the prefix. `Exists` when names clash.
    rpc promote(volume : String), timeout: 60.seconds
    # Destroys the snapshot `volume@name` of a managed volume, deferred
    # (`zfs destroy -d`): one that clones still need is removed with its last
    # clone (`SnapshotInfo#defer_destroy` is set meanwhile).
    rpc destroy_deferred(snapshot : String), timeout: 60.seconds
    # Clones *snapshot* (`volume@name`, any snapshot of a managed volume) to
    # *target*, grown to *size* (empty string: the source's size). Waits for
    # the device node.
    rpc clone_snapshot(snapshot : String, target : String, size : String), timeout: 60.seconds
    # The snapshots of *volume* (oldest first) with their properties.
    rpc snapshots(volume : String), returns: Array(SnapshotInfo)
    # Space used by *name* (the configured prefix or below); the empty name is
    # the pool the prefix lives in.
    rpc usage(name : String), returns: Usage
    # Marks the existing volume *name* as managed (for volumes created before
    # the service or by `zfs(8)` directly). Whoever may call it can claim any
    # volume below the prefix: enable it for a setup step only.
    rpc adopt(name : String)
    # Volumes at and below *prefix* (empty: the configured prefix).
    rpc list(prefix : String), returns: Array(Entry)
    # True when *name* (a volume or `volume@snapshot`) exists and is managed
    # by the service; a lookup that cannot fail, and is not logged.
    rpc exists(name : String), returns: Bool
    # Snapshots of *volume* that have clones: snapshot name to clone names.
    rpc dependents(volume : String), returns: Hash(String, Array(String))

    # The operation is not enabled, or the name is outside the allowed
    # prefix, or the dataset is not managed by the service. *reason* is one
    # of "unconfigured", "operation", "prefix", "unmanaged", "kind". An
    # expected refusal: it does not spend the peer's error budget.
    error Denied, reason : String, benign: true
    # A request that is malformed (name, size, snapshot or image). *reason*
    # is a fixed text (never the client's input).
    error Invalid, reason : String
    # A configured limit would be exceeded: "volume_size", "datasets" or
    # "image_size".
    error LimitExceeded, limit : String, benign: true
    error NotFound, name : String, benign: true
    error Exists, name : String, benign: true
    error Busy, name : String, benign: true
    # Any other ZFS failure; the details stay in the service's log.
    error Failed, operation : String
  end
end
