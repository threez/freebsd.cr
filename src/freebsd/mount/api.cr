module FreeBSD::Mount
  # Every mounted filesystem (getfsstat(2), like mount(8) without
  # arguments), in mount order.
  def self.all : Array(MountPoint)
    {% if flag?(:freebsd) %}
      loop do
        count = LibMount.getfsstat(nil, 0, LibMount::MNT_NOWAIT)
        raise Error.from_errno("getfsstat", "") if count < 0
        buffer = Slice(LibMount::Statfs).new(count + 4) { LibMount::Statfs.new }
        got = LibMount.getfsstat(buffer.to_unsafe, buffer.bytesize.to_i64, LibMount::MNT_NOWAIT)
        raise Error.from_errno("getfsstat", "") if got < 0
        # More mounts appeared in between when the buffer is full: retry.
        next if got == buffer.size
        return buffer[0, got].map { |sfs| MountPoint.from_statfs(sfs) }.to_a
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The filesystem mounted exactly on `path`, or nil. With several mounts
  # stacked on one directory, the topmost.
  def self.find(path : String | Path) : MountPoint?
    target = normalize(path)
    all.reverse_each.find { |mount| mount.path == target }
  end

  # True if something is mounted exactly on `path`.
  def self.mounted?(path : String | Path) : Bool
    !find(path).nil?
  end

  # The filesystem that holds `path` (statfs(2), like df(1)).
  def self.of(path : String | Path) : MountPoint
    Spec.check_text!(path.to_s, "path")
    {% if flag?(:freebsd) %}
      sfs = LibMount::Statfs.new
      raise Error.from_errno("statfs", path.to_s) if LibMount.statfs(path.to_s, pointerof(sfs)) != 0
      MountPoint.from_statfs(sfs)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Mounts `spec` and returns the new mount point. Kernel errors carry the
  # kernel's message (nmount(2) `errmsg`).
  def self.mount(spec : Spec) : MountPoint
    nmount(spec.to_iov_pairs, spec.flags.value.to_i32!, spec.path)
    find(spec.path) || raise NotFoundError.new("nmount", "#{spec.path}: mounted, but not listed")
  end

  # Mounts filesystem `type` on `path` from `from`, refined by the block
  # (see `Spec`).
  #
  # ```
  # FreeBSD::Mount.mount(:nullfs, "/jails/web/data", from: "/data") { read_only }
  # FreeBSD::Mount.mount(:linprocfs, "/compat/linux/proc", from: "linprocfs")
  # ```
  def self.mount(type : String | Symbol, path : String | Path, *, from : String | Path? = nil) : MountPoint
    Spec.new(type, path, from).mount
  end

  # :ditto:
  def self.mount(type : String | Symbol, path : String | Path, *, from : String | Path? = nil, &) : MountPoint
    spec = Spec.new(type, path, from)
    with spec yield spec
    spec.mount
  end

  # Mounts a nullfs(5) view of directory `from` on `path` (see `Spec.nullfs`).
  def self.nullfs(from : String | Path, path : String | Path, *, read_only : Bool = false) : MountPoint
    Spec.nullfs(from, path, read_only: read_only).mount
  end

  # :ditto:
  def self.nullfs(from : String | Path, path : String | Path, *, read_only : Bool = false, &) : MountPoint
    spec = Spec.nullfs(from, path, read_only: read_only)
    with spec yield spec
    spec.mount
  end

  # Mounts a tmpfs(5) on `path` (see `Spec.tmpfs`).
  def self.tmpfs(path : String | Path, *, size : Int | String? = nil, mode : Int? = nil,
                 uid : Int? = nil, gid : Int? = nil, inodes : Int? = nil) : MountPoint
    Spec.tmpfs(path, size: size, mode: mode, uid: uid, gid: gid, inodes: inodes).mount
  end

  # :ditto:
  def self.tmpfs(path : String | Path, *, size : Int | String? = nil, mode : Int? = nil,
                 uid : Int? = nil, gid : Int? = nil, inodes : Int? = nil, &) : MountPoint
    spec = Spec.tmpfs(path, size: size, mode: mode, uid: uid, gid: gid, inodes: inodes)
    with spec yield spec
    spec.mount
  end

  # Mounts a devfs(5) on `path`, filtered by `ruleset` (see `Spec.devfs`).
  def self.devfs(path : String | Path, *, ruleset : Int? = nil) : MountPoint
    Spec.devfs(path, ruleset: ruleset).mount
  end

  # Mounts procfs(5) on `path`.
  def self.procfs(path : String | Path) : MountPoint
    Spec.procfs(path).mount
  end

  # Mounts fdescfs(5) on `path`.
  def self.fdescfs(path : String | Path) : MountPoint
    Spec.fdescfs(path).mount
  end

  # Mounts `spec`, yields the mount point and unmounts it when the block
  # ends (also when it raises). The unmount only happens if the mount point
  # still holds the file system this call mounted (same `fsid`): when the
  # path was unmounted and something else mounted on it meanwhile, it is
  # left alone and `Error` is raised.
  #
  # ```
  # FreeBSD::Mount.with(FreeBSD::Mount::Spec.tmpfs("/mnt/scratch", size: "1g")) do |scratch|
  #   File.write("/mnt/scratch/x", "…")
  # end
  # ```
  def self.with(spec : Spec, & : MountPoint -> T) : T forall T
    mount = mount(spec)
    begin
      yield mount
    ensure
      current = find(spec.path)
      if current && current.fsid != mount.fsid
        raise Error.new("unmount", "#{spec.path}: now holds a different file system than the one mounted here; not unmounting it")
      end
      unmount(spec.path, busy_timeout: 2.seconds)
    end
  end

  # Unmounts the filesystem on `path` (unmount(2)). `force: true` unmounts
  # even when files are open on it. With `busy_timeout` an EBUSY is retried
  # for that long (processes just killed may still hold it), then forced.
  def self.unmount(path : String | Path, *, force : Bool = false, busy_timeout : Time::Span? = nil) : Nil
    {% if flag?(:freebsd) %}
      target = Spec.check_text!(path.to_s, "path")
      deadline = busy_timeout.try { |timeout| Time.instant + timeout }
      loop do
        return if LibMount.unmount(target, force ? MNT_FORCE : 0) == 0
        errno = Errno.value
        if errno.ebusy? && deadline && !force
          if Time.instant >= deadline
            force = true
          else
            sleep 50.milliseconds
          end
          next
        end
        # The kernel says EINVAL for a path that is not a mount point.
        if errno.einval? && !mounted?(target)
          raise NotFoundError.new("unmount", "unmount #{target}: not a mount point", errno)
        end
        raise Error.from_errno("unmount", target, errno)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Unmounts the file system with the id *fsid* (`MountPoint#fsid`), without
  # looking up a path (unmount(2), `MNT_BYFSID`).
  def self.unmount_by_fsid(fsid : {Int32, Int32}, *, force : Bool = false) : Nil
    {% if flag?(:freebsd) %}
      target = "FSID:#{fsid[0]}:#{fsid[1]}"
      return if LibMount.unmount(target, MNT_BYFSID | (force ? MNT_FORCE : 0)) == 0
      errno = Errno.value
      raise NotFoundError.new("unmount", "unmount #{target}: no such file system", errno) if errno.enoent? || errno.einval?
      raise Error.from_errno("unmount", target, errno)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  ERRMSG_SIZE = 256

  # Calls nmount(2) with `pairs` plus an `errmsg` buffer for the kernel's
  # explanation.
  # :nodoc:
  def self.nmount(pairs : Array({String, String?}), flags : Int32, subject : String) : Nil
    {% if flag?(:freebsd) %}
      errmsg = Bytes.new(ERRMSG_SIZE)
      strings = [] of Bytes
      iov = [] of LibMount::Iovec
      add = ->(text : String?) do
        if text
          bytes = Bytes.new(text.bytesize + 1)
          text.to_slice.copy_to(bytes)
          strings << bytes
          iov << LibMount::Iovec.new(iov_base: bytes.to_unsafe.as(Void*), iov_len: bytes.size)
        else
          iov << LibMount::Iovec.new(iov_base: Pointer(Void).null, iov_len: 0)
        end
      end
      pairs.each do |name, value|
        Spec.check_text!(name, "option name")
        Spec.check_text!(value, "option value") if value
        add.call(name)
        add.call(value)
      end
      add.call("errmsg")
      iov << LibMount::Iovec.new(iov_base: errmsg.to_unsafe.as(Void*), iov_len: errmsg.size)
      if LibMount.nmount(iov.to_unsafe, iov.size.to_u32, flags) != 0
        errno = Errno.value
        message = String.new(errmsg.to_unsafe)
        raise Error.from_errno("nmount", subject, errno, message)
      end
      strings.size # keep the strings alive until here
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  private def self.normalize(path : String | Path) : String
    text = path.to_s
    begin
      File.realpath(text)
    rescue File::Error
      text.size > 1 ? text.rchop('/') : text
    end
  end
end
