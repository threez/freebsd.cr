module FreeBSD::BE
  # Base class for all boot environment failures.
  class Error < Exception
    # The operation that failed (`"be_create"`, `"libbe_init"`, …).
    getter op : String
    # libbe's `be_error_t` (`BE_ERR_*`), 0 when not from libbe.
    getter code : Int32

    def initialize(@op : String, message : String, @code : Int32 = 0)
      super(message)
    end

    # Maps a libbe error code to the matching class. *detail* is libbe's
    # own description (`libbe_error_description`).
    def self.from_code(op : String, subject : String, code : Int32, detail : String) : Error
      text = "#{op} #{subject}: #{detail}"
      klass = case code
              when 1                  then InvalidNameError
              when 2                  then ExistsError
              when 3                  then NotFoundError
              when 4                  then PermissionError
              when 5                  then ActiveError
              when 6, 12              then MountedError
              when 13                 then NotMountedError
              when 7, 8, 9, 10        then PathError
              when 17                 then NoPoolError
              when 11, 20, 21         then OriginError
              when 14, 15, 16, 18, 19 then ZfsError
              else                         Error
              end
      klass.new(op, text, code)
    end
  end

  # The name is not a valid boot environment name.
  class InvalidNameError < Error; end

  # A boot environment (or snapshot) of that name exists already.
  class ExistsError < Error; end

  # No such boot environment or snapshot.
  class NotFoundError < Error; end

  # Not root (or not allowed to use /dev/zfs).
  class PermissionError < Error; end

  # The boot environment is the active one (or the one booted next) and
  # cannot be destroyed.
  class ActiveError < Error; end

  # The boot environment is mounted: unmount it first (or force), or it is
  # already mounted.
  class MountedError < Error; end

  # The boot environment is not mounted.
  class NotMountedError < Error; end

  # The mount point is unsuitable, busy, too long, or the dataset's
  # `mountpoint` is not `/`.
  class PathError < Error; end

  # The host did not boot from a ZFS boot environment, the BE root does
  # not exist, or the operation is unsupported on this pool.
  class NoPoolError < Error; end

  # The origin snapshot is missing or invalid, or the snapshot has clones.
  class OriginError < Error; end

  # A libzfs call, an I/O operation or an allocation failed.
  class ZfsError < Error; end

  # Raised when `freebsd/be` is used on a platform it does not support.
  class UnsupportedPlatformError < Error
    def initialize(op : String = "be", message : String = "FreeBSD::BE requires FreeBSD", code : Int32 = 0)
      super(op, message, code)
    end
  end
end
