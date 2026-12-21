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

# The nvlist API of the ZFS service (`FreeBSD::Services::Zfs::Api`; its
# generated `Client` is the typed client). Only volumes (zvols) are handled;
# the service never mounts, sends or receives anything.
#
# Lists cross the wire as text (`Zfs.parse_list`, `Zfs.parse_pairs`): one
# entry per line, fields separated by a tab. Sizes are zfs(8) size strings
# (`"20G"`), parsed by `Policy`.
FreeBSD::Privsep.service FreeBSD::Services::Zfs::Api do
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
  # lines of `snapshot<TAB>clone`.
  rpc rollback_blockers(volume : String, snapshot : String), returns: String
  # Grows a managed volume (never shrinks).
  rpc grow(volume : String, size : String)
  # Destroys a managed volume (with its snapshots) or one snapshot of it.
  rpc destroy(name : String), timeout: 60.seconds
  # Volumes at and below *prefix* (empty: the configured prefix): lines of
  # `kind<TAB>name<TAB>managed(0|1)`.
  rpc list(prefix : String), returns: String
  # Snapshots of *volume* that have clones: lines of `snapshot<TAB>clone`.
  rpc dependents(volume : String), returns: String

  # The operation is not enabled, or the name is outside the allowed
  # prefix, or the dataset is not managed by the service. *reason* is one
  # of "unconfigured", "operation", "prefix", "unmanaged", "kind".
  error Denied, reason : String
  # A request that is malformed (name, size, snapshot or image). *reason*
  # is a fixed text (never the client's input).
  error Invalid, reason : String
  # A configured limit would be exceeded: "volume_size", "datasets" or
  # "image_size".
  error LimitExceeded, limit : String
  error NotFound, name : String
  error Exists, name : String
  error Busy, name : String
  # Any other ZFS failure; the details stay in the service's log.
  error Failed, operation : String
end
