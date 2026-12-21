module FreeBSD::ZFS
  {% if flag?(:freebsd) %}
    # :nodoc:
    # Opens a raw handle or raises the libzfs error.
    def self.open_handle(name : String, types : Int32 = Kind::Dataset.value) : LibZFS::ZfsHandle
      check_no_nul!(name)
      with_handle do |hdl|
        zhp = LibZFS.zfs_open(hdl, name, types)
        raise Error.from_libzfs("zfs_open", hdl) if zhp.null?
        zhp
      end
    end

    # :nodoc:
    def self.property_pairs(props : Hash | NamedTuple | Properties | Nil) : Array({String, String})
      case props
      when Properties then props.to_a
      when Nil        then [] of {String, String}
      else                 normalize(props)
      end
    end

    # :nodoc:
    # Mounts a new filesystem like zfs(8) does after create/clone/receive:
    # only when `canmount=on` and the mountpoint is a path.
    def self.automount(dataset : Dataset) : Nil
      return unless (fs = dataset.as?(Filesystem))
      return unless fs.get("canmount") == "on"
      mountpoint = fs.get("mountpoint")
      return if mountpoint.nil? || mountpoint == "none" || mountpoint == "legacy"
      fs.mount unless fs.mounted?
    end

    # :nodoc:
    # Runs the block with *io*'s descriptor in blocking mode: the kernel
    # (send) or libzfs (receive) do plain read(2)/write(2) on it.
    def self.blocking(io : IO::FileDescriptor | Socket, &)
      fd = io.fd
      flags = LibC.fcntl(fd, LibC::F_GETFL)
      LibC.fcntl(fd, LibC::F_SETFL, flags & ~LibC::O_NONBLOCK) if flags & LibC::O_NONBLOCK != 0
      begin
        yield fd
      ensure
        LibC.fcntl(fd, LibC::F_SETFL, flags) if flags & LibC::O_NONBLOCK != 0
      end
    end
  {% end %}

  # Opens dataset *name* (filesystem, volume or snapshot). Raises
  # `NotFoundError` if it does not exist.
  #
  # ```
  # fs = FreeBSD::ZFS.open("zroot/usr/home")
  # fs["compression"] # => "lz4"
  # ```
  def self.open(name : String) : Dataset
    {% if flag?(:freebsd) %}
      Dataset.wrap(open_handle(name))
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Like `.open` but returns nil when the dataset does not exist.
  def self.open?(name : String) : Dataset?
    open(name)
  rescue NotFoundError
    nil
  end

  # Opens filesystem *name*; raises `TypeMismatchError` for other types.
  def self.filesystem(name : String) : Filesystem
    open(name).as?(Filesystem) || raise TypeMismatchError.new("zfs_open", "#{name}: not a filesystem")
  end

  # Opens volume *name*; raises `TypeMismatchError` for other types.
  def self.volume(name : String) : Volume
    open(name).as?(Volume) || raise TypeMismatchError.new("zfs_open", "#{name}: not a volume")
  end

  # Opens snapshot *name* (`pool/fs@snap`).
  def self.snapshot!(name : String) : Snapshot
    open(name).as?(Snapshot) || raise TypeMismatchError.new("zfs_open", "#{name}: not a snapshot")
  end

  # True if a dataset *name* of one of the *kinds* exists.
  def self.exists?(name : String, kind : Kind = Kind::Dataset) : Bool
    {% if flag?(:freebsd) %}
      check_no_nul!(name)
      with_handle { |hdl| LibZFS.zfs_dataset_exists(hdl, name, kind.value) != 0 }
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The root filesystem of every imported pool.
  def self.roots : Array(Filesystem)
    {% if flag?(:freebsd) %}
      with_handle do |hdl|
        Dataset.collect { |cb, data| LibZFS.zfs_iter_root(hdl, cb, data) }
      end.compact_map(&.as?(Filesystem)).sort_by!(&.name)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Lists datasets like `zfs list -r`: *root* (or every pool) and all
  # descendant filesystems and volumes, depth-first. With
  # `snapshots: true` each dataset's snapshots follow it (`-t all`).
  def self.list(root : String? = nil, *, snapshots : Bool = false) : Array(Dataset)
    tops = root ? [open(root)] : roots.map(&.as(Dataset))
    tops.flat_map { |top| walk(top, snapshots) }
  end

  private def self.walk(dataset : Dataset, snapshots : Bool) : Array(Dataset)
    result = [dataset] of Dataset
    if dataset.is_a?(Container)
      container = dataset.as(Container)
      result.concat(container.snapshots) if snapshots
      container.children.each { |child| result.concat(walk(child, snapshots)) }
    end
    result
  end

  # Creates filesystem *name* (`zfs create`) and mounts it when
  # `canmount=on` (pass `mount: false` to skip, like `zfs create -u`).
  # `parents: true` creates missing ancestors (`-p`).
  #
  # ```
  # FreeBSD::ZFS.create("tank/www", properties: {"compression" => "lz4"})
  # FreeBSD::ZFS.create "tank/www" do
  #   mountpoint "/www"
  #   quota "10G"
  # end
  # ```
  def self.create(name : String, *, parents : Bool = false, mount : Bool = true,
                  properties : Hash | NamedTuple | Properties? = nil) : Filesystem
    create_dataset(name, Kind::Filesystem.value, parents, property_pairs(properties)).tap do |dataset|
      automount(dataset) if mount
    end.as(Filesystem)
  end

  # :ditto:
  def self.create(name : String, *, parents : Bool = false, mount : Bool = true, &) : Filesystem
    props = Properties.new
    with props yield props
    create(name, parents: parents, mount: mount, properties: props)
  end

  # Creates volume *name* of *size* (bytes or `"10G"`), like
  # `zfs create -V`. `sparse: true` skips the refreservation (`-s`).
  def self.create_volume(name : String, size : Int | String, *, sparse : Bool = false, parents : Bool = false,
                         properties : Hash | NamedTuple | Properties? = nil) : Volume
    pairs = property_pairs(properties).reject { |key, _| key == "volsize" }
    pairs.unshift({"volsize", size.to_s})
    pairs << {"refreservation", "none"} if sparse && pairs.none? { |key, _| key == "refreservation" }
    create_dataset(name, Kind::Volume.value, parents, pairs).as(Volume)
  end

  # :ditto:
  def self.create_volume(name : String, size : Int | String, *, sparse : Bool = false, parents : Bool = false, &) : Volume
    props = Properties.new
    with props yield props
    create_volume(name, size, sparse: sparse, parents: parents, properties: props)
  end

  private def self.create_dataset(name : String, type : Int32, parents : Bool, pairs : Array({String, String})) : Dataset
    {% if flag?(:freebsd) %}
      check_no_nul!(name)
      nvl = pairs.empty? ? nil : NvList.strings(pairs)
      begin
        with_handle do |hdl|
          check("zfs_create_ancestors", hdl, LibZFS.zfs_create_ancestors(hdl, name)) if parents && name.includes?('/')
          check("zfs_create", hdl, LibZFS.zfs_create(hdl, name, type, nvl.try(&.ptr) || LibNvpair::Nvlist.null))
        end
      ensure
        nvl.try &.free
      end
      open(name)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Takes snapshot *name* (`pool/fs@snap`, `zfs snapshot`). With
  # `recursive: true` the same-named snapshot of every descendant is taken
  # atomically. *properties* are user properties for the snapshot.
  def self.snapshot(name : String, *, recursive : Bool = false,
                    properties : Hash | NamedTuple | Properties? = nil) : Snapshot
    {% if flag?(:freebsd) %}
      check_no_nul!(name)
      pairs = property_pairs(properties)
      nvl = pairs.empty? ? nil : NvList.strings(pairs)
      begin
        with_handle do |hdl|
          check("zfs_snapshot", hdl, LibZFS.zfs_snapshot(hdl, name, recursive ? 1 : 0, nvl.try(&.ptr) || LibNvpair::Nvlist.null))
        end
      ensure
        nvl.try &.free
      end
      snapshot!(name)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Destroys dataset *name* (see `Dataset#destroy`).
  def self.destroy(name : String, *, recursive : Bool = false, defer : Bool = false, force_unmount : Bool = false) : Nil
    open(name).destroy(recursive: recursive, defer: defer, force_unmount: force_unmount)
  end

  # Properties a stream from a source you do not control must not set on the
  # receiving side (see `receive_plan`): where datasets mount, whether they
  # are shared, and whether they are delegated to a jail.
  UNTRUSTED_STREAM_EXCLUDE = ["mountpoint", "sharenfs", "sharesmb", "jailed"]

  # Properties forced for such a stream (`-o`): no setuid binaries, no device
  # nodes in received filesystems.
  UNTRUSTED_STREAM_OVERRIDES = [{"setuid", "off"}, {"devices", "off"}]

  # What `receive` hands to libzfs: the `-o` overrides, the `-x` exclusions
  # and whether the received filesystems are mounted (not `-u`).
  record ReceivePlan, overrides : Array({String, String}), excluded : Array(String), mount : Bool

  # Works out the safe parameters of a receive (pure, no libzfs; used by
  # `receive`).
  #
  # A stream carries properties (`mountpoint`, `setuid`, `devices`, `canmount`,
  # `sharenfs`, `jailed` ...) and libzfs applies them and mounts the result
  # at the stored mountpoint, as zfs(8) does without `-u`. For a stream
  # from a source you do not control that puts attacker files (setuid
  # binaries, device nodes) over any directory it names. So unless
  # *trusted_stream* is true: nothing is mounted (*mount* nil means
  # `trusted_stream`), `UNTRUSTED_STREAM_EXCLUDE` are excluded (`-x`: the
  # received dataset inherits them from its parent) and
  # `UNTRUSTED_STREAM_OVERRIDES` are forced (`-o`). Properties you pass in
  # *properties* win over those overrides, and a property you set is never
  # also excluded; *exclude* adds more `-x` names.
  def self.receive_plan(properties : Hash | NamedTuple | Properties? = nil, *, mount : Bool? = nil,
                        trusted_stream : Bool = false, exclude : Enumerable(String)? = nil) : ReceivePlan
    given = case properties
            when Properties then properties.to_a
            when Nil        then [] of {String, String}
            else                 normalize(properties)
            end
    overrides = [] of {String, String}
    excluded = [] of String
    unless trusted_stream
      UNTRUSTED_STREAM_OVERRIDES.each { |pair| overrides << pair }
      UNTRUSTED_STREAM_EXCLUDE.each { |name| excluded << name }
    end
    exclude.try &.each { |name| excluded << name unless excluded.includes?(name) }
    given.each do |key, value|
      overrides.reject! { |name, _| name == key }
      overrides << {key, value}
      excluded.delete(key)
    end
    (overrides.map(&.[0]) + excluded).each { |name| check_no_nul!(name, "property name") }
    overrides.each { |_, value| check_no_nul!(value, "property value") }
    ReceivePlan.new(overrides, excluded, mount.nil? ? trusted_stream : mount)
  end

  # :nodoc:
  # Raises `ArgumentError` for a string with a NUL byte: libzfs would see
  # only the part before it, so a check done on the whole string would not
  # be about what is used.
  def self.check_no_nul!(value : String, what : String = "name") : String
    raise ArgumentError.new("#{what} contains a NUL byte") if value.byte_index(0_u8)
    value
  end

  # Receives a send stream from *io* into *target* (`zfs receive`) and
  # returns the received snapshot's dataset. *target* is a filesystem or
  # volume name (the snapshot keeps its name from the stream) or a full
  # `pool/fs@snap` name.
  #
  # `force: true` rolls the target back to its latest snapshot first
  # (`-F`); *properties* override properties from the stream (`-o`);
  # *exclude* names stream properties to ignore (`-x`).
  #
  # **A stream is input from whoever made it.** By default (`trusted_stream:
  # false`) nothing is mounted, the stream's `mountpoint`, `sharenfs`,
  # `sharesmb` and `jailed` are ignored and `setuid` and `devices` are forced
  # off (see `receive_plan`), so a foreign stream cannot mount files over
  # `/etc`. Mount afterwards with `Filesystem#mount` once you have looked at
  # it. Pass `trusted_stream: true` for your own backups to get plain
  # `zfs receive` behaviour (`mount:` then defaults to true; an explicit
  # `mount:` always wins).
  #
  # *io* must be backed by a file descriptor (see `Snapshot#send`).
  #
  # ```
  # File.open("/backup/www.zfs") { |f| FreeBSD::ZFS.receive("tank/restore", f, trusted_stream: true) }
  # ```
  def self.receive(target : String, io : IO::FileDescriptor | Socket, *, force : Bool = false, mount : Bool? = nil,
                   resumable : Bool = false, properties : Hash | NamedTuple | Properties? = nil,
                   trusted_stream : Bool = false, exclude : Enumerable(String)? = nil) : Dataset
    check_no_nul!(target, "target")
    plan = receive_plan(properties, mount: mount, trusted_stream: trusted_stream, exclude: exclude)
    {% if flag?(:freebsd) %}
      nvl = if plan.overrides.empty? && plan.excluded.empty?
              nil
            else
              list = NvList.strings(plan.overrides)
              plan.excluded.each { |name| list.add_flag(name) } # `-x`: a bare name
              list
            end
      flags = LibZFS::Recvflags.new
      flags.force = force ? 1 : 0
      flags.nomount = plan.mount ? 0 : 1
      flags.resumable = resumable ? 1 : 0
      begin
        blocking(io) do |fd|
          with_handle do |hdl|
            ret = LibZFS.zfs_receive(hdl, target, nvl.try(&.ptr) || LibNvpair::Nvlist.null, pointerof(flags), fd, Pointer(Void).null)
            check("zfs_receive", hdl, ret)
          end
        end
      ensure
        nvl.try &.free
      end
      open(target.split('@', 2).first)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
