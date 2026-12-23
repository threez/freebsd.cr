module FreeBSD::Services::Mount
  # One mount the service owns: *target* is the mount point, *type* the
  # filesystem type, *source* what is mounted there (a directory for nullfs).
  record Entry, target : String, type : String, source : String, read_only : Bool do
    include ::FreeBSD::Privsep::Fields
  end

  # The API of the mount service (`FreeBSD::Services::Mount::Api`; its
  # generated `Client` is the typed client): nullfs shares below the jail
  # directories the policy names, and the linuxulator mount set of a jail.
  # A mount belongs to the service when its type is one the policy allows and
  # it lies below a target prefix (a nullfs also needs its source below a
  # source prefix), so the service never unmounts what it could not mount.
  FreeBSD::Privsep.service Api do
    # Mounts the directory *source* on *target* as nullfs (nosuid always,
    # `read_only` as asked). True when mounted now, false when the same
    # mount was there already.
    rpc nullfs(source : String, target : String, read_only : Bool), returns: Bool
    # Mounts linprocfs, linsysfs, devfs, fdescfs and a tmpfs for `/dev/shm`
    # below *root*`/compat/linux` (the directories are made when missing).
    # Returns how many were mounted now.
    rpc linux(root : String), returns: Int32
    # Unmounts the mount on *target* when the service owns it; false when
    # nothing is mounted there.
    rpc unmount(target : String), returns: Bool
    # Unmounts every owned mount at or below *under*, the deepest first.
    # Returns how many were unmounted.
    rpc unmount_all(under : String), returns: Int32
    # The owned mounts at or below *under*.
    rpc mounts(under : String), returns: Array(Entry)

    # The service is not configured, the feature is off, or the mount is not
    # one of the service's. *reason* is a fixed text.
    error Denied, reason : String, benign: true
    # A malformed path. *reason* is a fixed text.
    error Invalid, reason : String, benign: true
    # `max_mounts` would be exceeded.
    error LimitExceeded, limit : String, benign: true
    # The mount point is in use (open files, or another mount on it).
    error Busy, target : String, benign: true
    # Any other failure; the details stay in the service's log.
    error Failed, operation : String, benign: true
  end
end
