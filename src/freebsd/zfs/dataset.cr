module FreeBSD::ZFS
  # An open ZFS dataset: a `Filesystem`, `Volume` or `Snapshot`.
  #
  # A dataset wraps a libzfs `zfs_handle_t`, which caches the dataset's
  # properties when it is opened (and refreshes them after every change
  # made through it). Call `#reload` to see changes made elsewhere. The
  # handle is released by `#close` or when the object is collected.
  abstract class Dataset
    {% if flag?(:freebsd) %}
      getter name : String
      @handle : LibZFS::ZfsHandle

      # :nodoc:
      def initialize(@handle : LibZFS::ZfsHandle)
        @name = String.new(LibZFS.zfs_get_name(@handle))
      end

      # :nodoc:
      # Wraps a handle in the subclass matching its type (takes ownership).
      def self.wrap(zhp : LibZFS::ZfsHandle) : Dataset
        case LibZFS.zfs_get_type(zhp)
        when LibZFS::ZFS_TYPE_FILESYSTEM then Filesystem.new(zhp)
        when LibZFS::ZFS_TYPE_VOLUME     then Volume.new(zhp)
        when LibZFS::ZFS_TYPE_SNAPSHOT   then Snapshot.new(zhp)
        else
          LibZFS.zfs_close(zhp)
          raise TypeMismatchError.new("zfs_open", "unsupported dataset type")
        end
      end

      # :nodoc:
      def self.collect(& : LibZFS::ZfsIterF, Void* -> Int32) : Array(Dataset)
        handles = [] of LibZFS::ZfsHandle
        box = Box.box(handles)
        yield ->(zhp : LibZFS::ZfsHandle, data : Void*) {
          Box(Array(LibZFS::ZfsHandle)).unbox(data) << zhp
          0
        }, box
        handles.map { |zhp| wrap(zhp) }
      end

      # :nodoc:
      def handle : LibZFS::ZfsHandle
        raise Error.new("zfs_open", "dataset #{@name} is closed") if @handle.null?
        @handle
      end
    {% else %}
      def name : String
        raise UnsupportedPlatformError.new
      end
    {% end %}

    # The dataset type.
    abstract def kind : Kind

    # Name of the pool the dataset lives in.
    def pool_name : String
      @name.split(/[\/@#]/, 2).first
    end

    # The pool the dataset lives in.
    def pool : Pool
      Pool.open(pool_name)
    end

    # The last component of the name (`"www"` for `tank/srv/www`,
    # `"daily"` for `tank/www@daily`).
    def short_name : String
      @name.split(/[\/@#]/).last
    end

    # The parent filesystem (nil for a pool's root dataset). For a snapshot
    # this is the filesystem or volume it belongs to (see `Snapshot#dataset`).
    def parent : Dataset?
      if index = @name.rindex('/')
        ZFS.open(@name[0, index])
      end
    end

    # --- properties ---------------------------------------------------------

    # The value of property *name* as `zfs get` prints it (`"lz4"`,
    # `"1.50G"`, `"on"`). With `parsable: true` numbers are raw (like
    # `zfs get -p`). Works for native properties, user properties
    # (`"com.example:role"`), `userquota@user`, `written@snap` and
    # friends. Returns nil when the property is not set or does not apply.
    def get(name : String, *, parsable : Bool = false) : String?
      property(name, parsable: parsable).try &.value
    end

    # Like `#get` but raises `InvalidError` when there is no value.
    def [](name : String) : String
      get(name) || raise InvalidError.new("zfs_prop_get", "#{@name}: no value for property #{name.inspect}")
    end

    # :ditto:
    def []?(name : String) : String?
      get(name)
    end

    # The value of property *name* with its source (nil if it has none).
    def property(name : String, *, parsable : Bool = false) : Property?
      {% if flag?(:freebsd) %}
        ZFS.with_handle do
          if id = ZFS.prop_id(name)
            native_property(id, name, parsable)
          elsif ZFS.user_property?(name)
            user_properties_unlocked[name]?
          elsif LibZFS.zfs_prop_userquota(name) != 0
            buf = Bytes.new(LibZFS::ZFS_MAXPROPLEN)
            next nil unless LibZFS.zfs_prop_get_userquota(handle, name, buf, buf.size, parsable ? 1 : 0) == 0
            Property.new(name, String.new(buf.to_unsafe), Source::Local)
          elsif LibZFS.zfs_prop_written(name) != 0
            buf = Bytes.new(LibZFS::ZFS_MAXPROPLEN)
            next nil unless LibZFS.zfs_prop_get_written(handle, name, buf, buf.size, parsable ? 1 : 0) == 0
            Property.new(name, String.new(buf.to_unsafe), Source::None)
          else
            raise InvalidError.new("zfs_prop_get", "invalid property #{name.inspect}")
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # A numeric property as an integer (sizes in bytes, timestamps in
    # seconds, `on`/`off` as 1/0). Raises `InvalidError` if it has no
    # numeric value.
    def int(name : String) : UInt64
      {% if flag?(:freebsd) %}
        ZFS.with_handle do
          id = ZFS.prop_id(name) || raise InvalidError.new("zfs_prop_get_numeric", "not a native property: #{name.inspect}")
          value = 0_u64
          src = 0
          if LibZFS.zfs_prop_get_numeric(handle, id, pointerof(value), pointerof(src), Pointer(LibC::Char).null, 0) != 0
            raise InvalidError.new("zfs_prop_get_numeric", "#{@name}: no numeric value for #{name.inspect}")
          end
          value
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Every native property that has a value for this dataset plus all user
    # properties, like `zfs get all`.
    def properties(*, parsable : Bool = false) : Hash(String, Property)
      {% if flag?(:freebsd) %}
        ZFS.with_handle do
          result = {} of String => Property
          ZFS.collect_props(kind.value).each do |id|
            name = String.new(LibZFS.zfs_prop_to_name(id))
            if prop = native_property(id, name, parsable)
              result[name] = prop
            end
          end
          result.merge!(user_properties_unlocked)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The user properties (`module:property`) with a value on this dataset
    # (set locally, inherited or received).
    def user_properties : Hash(String, Property)
      {% if flag?(:freebsd) %}
        ZFS.with_handle { user_properties_unlocked }
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Sets property *name* (`zfs set`).
    #
    # ```
    # fs.set("compression", :zstd)
    # fs.set("quota", "10G")
    # fs.set("com.example:role", "web")
    # ```
    def set(name : String, value : Value) : self
      update({name => value})
    end

    # Sets several properties at once; libzfs validates all of them before
    # changing any.
    def update(props : Hash | NamedTuple) : self
      apply(ZFS.normalize(props))
    end

    # :ditto:
    def update(**props) : self
      update(props)
    end

    # Sets properties with the DSL (see `Properties`).
    #
    # ```
    # fs.update do
    #   quota "20G"
    #   compression :zstd
    # end
    # ```
    def update(&) : self
      props = Properties.new
      with props yield props
      update(props)
    end

    # :ditto:
    def update(props : Properties) : self
      apply(props.to_a)
    end

    # Clears a locally set property so the value is inherited again
    # (`zfs inherit`). With `received: true` reverts to the received value
    # (`zfs inherit -S`).
    def inherit(name : String, *, received : Bool = false) : self
      {% if flag?(:freebsd) %}
        ZFS.check_no_nul!(name, "property name")
        ZFS.with_handle do |hdl|
          ZFS.check("zfs_prop_inherit", hdl, LibZFS.zfs_prop_inherit(handle, name, received ? 1 : 0))
        end
        self
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # --- common properties -----------------------------------------------

    # Space used by the dataset and its descendants, in bytes.
    def used : UInt64
      int("used")
    end

    # Space available to the dataset, in bytes.
    def available : UInt64
      int("available")
    end

    # Data referenced by the dataset, in bytes.
    def referenced : UInt64
      int("referenced")
    end

    # When the dataset was created.
    def created_at : Time
      Time.unix(int("creation").to_i64)
    end

    # The dataset's unique id.
    def guid : UInt64
      int("guid")
    end

    # Transaction group the dataset was created in (orders snapshots).
    def createtxg : UInt64
      int("createtxg")
    end

    # --- lifecycle -------------------------------------------------------

    # True while the dataset exists (checks the kernel, not the cache).
    def exists? : Bool
      {% if flag?(:freebsd) %}
        ZFS.with_handle { |hdl| LibZFS.zfs_dataset_exists(hdl, @name, kind.value) != 0 }
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Re-reads the dataset's properties from the kernel.
    def reload : self
      {% if flag?(:freebsd) %}
        fresh = ZFS.open_handle(@name, kind.value)
        old = @handle
        @handle = fresh
        LibZFS.zfs_close(old) unless old.null?
        self
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Renames the dataset (`zfs rename`); the object follows the new name.
    # `recursive: true` renames a snapshot on all descendants;
    # `force_unmount: true` forces unmounting of busy filesystems.
    def rename(new_name : String, *, recursive : Bool = false, force_unmount : Bool = false) : self
      {% if flag?(:freebsd) %}
        ZFS.check_no_nul!(new_name)
        flags = 0_u32
        flags |= LibZFS::RENAME_RECURSIVE if recursive
        flags |= LibZFS::RENAME_FORCEUNMOUNT if force_unmount
        ZFS.with_handle do |hdl|
          ZFS.check("zfs_rename", hdl, LibZFS.zfs_rename(handle, new_name, flags))
        end
        @name = new_name
        reload
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Destroys the dataset (`zfs destroy`). Mounted filesystems are
    # unmounted first. `recursive: true` also destroys all descendants and
    # snapshots (`zfs destroy -r`); clones elsewhere keep a snapshot alive
    # and make this fail. `defer: true` marks a held snapshot for deferred
    # destruction (`zfs destroy -d`). The object is closed afterwards.
    def destroy(*, recursive : Bool = false, defer : Bool = false, force_unmount : Bool = false) : Nil
      {% if flag?(:freebsd) %}
        destroy_tree(recursive, defer, force_unmount)
        close
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # :nodoc:
    protected def destroy_tree(recursive : Bool, defer : Bool, force_unmount : Bool) : Nil
      {% if flag?(:freebsd) %}
        if container = self.as?(Container)
          children = container.children
          snapshots = container.snapshots
          if recursive
            children.each(&.destroy_tree(true, defer, force_unmount))
            snapshots.reverse_each(&.destroy_tree(false, defer, force_unmount))
          elsif !children.empty? || !snapshots.empty?
            what = children.empty? ? "snapshots" : "children"
            raise BusyError.new("zfs_destroy", "cannot destroy '#{@name}': filesystem has #{what} (use recursive: true)")
          end
        end
        ZFS.with_handle do |hdl|
          if (fs = self.as?(Filesystem)) && fs.mounted?
            flags = force_unmount ? LibZFS::MS_FORCE : 0
            ZFS.check("zfs_unmount", hdl, LibZFS.zfs_unmount(handle, Pointer(LibC::Char).null, flags))
          end
          ZFS.check("zfs_destroy", hdl, LibZFS.zfs_destroy(handle, defer ? 1 : 0))
        end
      {% end %}
    end

    # Releases the libzfs handle. The object cannot be used afterwards.
    def close : Nil
      {% if flag?(:freebsd) %}
        unless @handle.null?
          LibZFS.zfs_close(@handle)
          @handle = LibZFS::ZfsHandle.null
        end
      {% end %}
    end

    def closed? : Bool
      {% if flag?(:freebsd) %}
        @handle.null?
      {% else %}
        true
      {% end %}
    end

    # Closes the libzfs handle when the object is collected, but only in a
    # single-threaded build: a finalizer runs on any thread without the
    # libzfs lock, and libzfs shares allocator state between handles. In a
    # multi-threaded build call `close` yourself (or use the block forms).
    def finalize
      {% unless flag?(:preview_mt) || flag?(:execution_context) %}
        close
      {% end %}
    end

    def ==(other : Dataset) : Bool
      name == other.name
    end

    def hash(hasher)
      name.hash(hasher)
    end

    def to_s(io : IO) : Nil
      io << @name
    end

    def inspect(io : IO) : Nil
      io << "#<" << self.class.name << ' ' << @name << '>'
    end

    {% if flag?(:freebsd) %}
      private def apply(pairs : Array({String, String})) : self
        return self if pairs.empty?
        nvl = NvList.strings(pairs)
        begin
          ZFS.with_handle do |hdl|
            ZFS.check("zfs_prop_set", hdl, LibZFS.zfs_prop_set_list(handle, nvl.ptr))
          end
        ensure
          nvl.free
        end
        self
      end

      private def native_property(id : Int32, name : String, parsable : Bool) : Property?
        buf = Bytes.new(LibZFS::ZFS_MAXPROPLEN)
        stat = Bytes.new(LibZFS::ZFS_MAX_DATASET_NAME_LEN)
        src = 0
        ret = LibZFS.zfs_prop_get(handle, id, buf, buf.size, pointerof(src), stat, stat.size, parsable ? 1 : 0)
        return nil unless ret == 0
        source = Source.from_zprop(src)
        from = source.inherited? ? String.new(stat.to_unsafe) : nil
        Property.new(name, String.new(buf.to_unsafe), source, from.presence)
      end

      private def user_properties_unlocked : Hash(String, Property)
        result = {} of String => Property
        ptr = LibZFS.zfs_get_user_props(handle)
        return result if ptr.null?
        NvList.new(ptr, false).each do |key, entry|
          next unless entry.is_a?(NvList)
          value = entry.string?("value") || next
          from = entry.string?("source")
          source, inherited = case from
                              when nil, @name then {Source::Local, nil}
                              when "$recvd"   then {Source::Received, nil}
                              else                 {Source::Inherited, from}
                              end
          result[key] = Property.new(key, value, source, inherited)
        end
        result
      end
    {% end %}
  end

  # Functionality shared by filesystems and volumes: snapshots, clones'
  # promotion and rollback.
  module Container
    # Child filesystems and volumes (one level), sorted by name.
    def children : Array(Dataset)
      {% if flag?(:freebsd) %}
        ZFS.with_handle do
          Dataset.collect { |cb, data| LibZFS.zfs_iter_filesystems_v2(handle, 0, cb, data) }
        end.sort_by!(&.name)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # All descendant filesystems and volumes, depth-first in name order
    # (like `zfs list -r`, without the dataset itself).
    def descendants : Array(Dataset)
      children.flat_map do |child|
        list = [child] of Dataset
        list.concat(child.as(Container).descendants) if child.is_a?(Container)
        list
      end
    end

    # This dataset's snapshots, oldest first.
    def snapshots : Array(Snapshot)
      {% if flag?(:freebsd) %}
        ZFS.with_handle do
          Dataset.collect { |cb, data| LibZFS.zfs_iter_snapshots_sorted_v2(handle, 0, cb, data, 0, 0) }
        end.map(&.as(Snapshot))
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The snapshot `name@short_name`, or nil.
    def snapshot?(short_name : String) : Snapshot?
      ZFS.open?("#{name}@#{short_name}").try &.as?(Snapshot)
    end

    # Takes snapshot `name@short_name` (`zfs snapshot`). With
    # `recursive: true` all descendants are snapshotted atomically too.
    #
    # ```
    # snap = fs.snapshot("before-upgrade")
    # snap = fs.snapshot("daily", recursive: true) { user "com.example:keep", "7d" }
    # ```
    def snapshot(short_name : String, *, recursive : Bool = false, properties : Hash | NamedTuple | Properties? = nil) : Snapshot
      ZFS.snapshot("#{name}@#{short_name}", recursive: recursive, properties: properties)
    end

    # :ditto:
    def snapshot(short_name : String, *, recursive : Bool = false, &) : Snapshot
      props = Properties.new
      with props yield props
      snapshot(short_name, recursive: recursive, properties: props)
    end

    # Rolls the dataset back to *snapshot* (`zfs rollback`). The kernel only
    # rolls back to the most recent snapshot (`BusyError` otherwise);
    # `destroy_newer: true`
    # destroys later snapshots first (`zfs rollback -r`).
    def rollback(snapshot : Snapshot | String, *, destroy_newer : Bool = false, force : Bool = false) : self
      {% if flag?(:freebsd) %}
        snap = snapshot.is_a?(Snapshot) ? snapshot : ZFS.snapshot!(snapshot.includes?('@') ? snapshot : "#{name}@#{snapshot}")
        unless snap.dataset_name == name
          raise InvalidError.new("zfs_rollback", "#{snap.name} is not a snapshot of #{name}")
        end
        # libzfs's zfs_rollback destroys newer snapshots and bookmarks
        # itself (zfs rollback -r); refuse unless asked to, like zfs(8).
        unless destroy_newer
          txg = snap.createtxg
          newer = snapshots.select { |other| other.createtxg > txg }.map(&.name)
          unless newer.empty?
            raise BusyError.new("zfs_rollback", "cannot rollback to '#{snap.name}': more recent snapshots exist (#{newer.join(", ")}); use destroy_newer: true")
          end
        end
        ZFS.with_handle do |hdl|
          ZFS.check("zfs_rollback", hdl, LibZFS.zfs_rollback(handle, snap.handle, force ? 1 : 0))
        end
        reload
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Makes this clone independent of its origin snapshot (`zfs promote`).
    def promote : self
      {% if flag?(:freebsd) %}
        ZFS.with_handle do |hdl|
          ZFS.check("zfs_promote", hdl, LibZFS.zfs_promote(handle))
        end
        reload
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The snapshot this dataset was cloned from, or nil.
    def origin : String?
      get("origin").presence
    end

    # True when the dataset is a clone.
    def clone? : Bool
      !origin.nil?
    end
  end

  # A ZFS filesystem.
  class Filesystem < Dataset
    include Container

    def kind : Kind
      Kind::Filesystem
    end

    # Where the filesystem is mounted, or nil when it is not mounted.
    def mounted_at : String?
      {% if flag?(:freebsd) %}
        ZFS.with_handle do
          where = Pointer(LibC::Char).null
          next nil unless LibZFS.zfs_is_mounted(handle, pointerof(where)) != 0
          next "" if where.null?
          path = String.new(where)
          LibC.free(where.as(Void*))
          path
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def mounted? : Bool
      !mounted_at.nil?
    end

    # The `mountpoint` property (`"none"` / `"legacy"` or a path).
    def mountpoint : String
      self["mountpoint"]
    end

    # Mounts the filesystem (`zfs mount`), optionally with temporary mount
    # *options* (`"ro,noexec"`).
    def mount(options : String? = nil) : self
      {% if flag?(:freebsd) %}
        ZFS.with_handle do |hdl|
          ZFS.check("zfs_mount", hdl, LibZFS.zfs_mount(handle, ZFS.cstr(options), 0))
        end
        self
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Unmounts the filesystem (`zfs unmount`, `-f` with `force: true`).
    def unmount(*, force : Bool = false) : self
      {% if flag?(:freebsd) %}
        ZFS.with_handle do |hdl|
          ZFS.check("zfs_unmount", hdl, LibZFS.zfs_unmount(handle, Pointer(LibC::Char).null, force ? LibZFS::MS_FORCE : 0))
        end
        self
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Delegates the filesystem (and its children) to jail *jid* (`zfs jail`).
    # The dataset needs `jailed=on`; inside the jail it can then be
    # mounted and managed. Accepts a jid or anything with a `#jid` (e.g. a
    # `FreeBSD::Jail::Handle`).
    def jail(jail) : self
      {% if flag?(:freebsd) %}
        jid = jail.is_a?(Int) ? jail : jail.jid
        ZFS.with_handle do |hdl|
          ZFS.check("zfs_jail", hdl, LibZFS.zfs_jail(handle, jid.to_i32, 1))
        end
        self
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Takes the filesystem back from jail *jid* (`zfs unjail`).
    def unjail(jail) : self
      {% if flag?(:freebsd) %}
        jid = jail.is_a?(Int) ? jail : jail.jid
        ZFS.with_handle do |hdl|
          ZFS.check("zfs_unjail", hdl, LibZFS.zfs_jail(handle, jid.to_i32, 0))
        end
        self
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end
  end

  # A ZFS volume (zvol), a block device at `/dev/zvol/<name>`.
  class Volume < Dataset
    include Container

    def kind : Kind
      Kind::Volume
    end

    # Logical size in bytes.
    def size : UInt64
      int("volsize")
    end

    # The device node.
    def device : String
      "/dev/zvol/#{name}"
    end

    # Waits until the device node exists (it appears asynchronously after
    # creation, clone or a `volmode` change) and returns its path. Raises
    # `TimeoutError` after *timeout*.
    def wait_device(timeout : Time::Span = 10.seconds) : String
      ZFS.wait_for_path(device, timeout)
    end

    # Snapshots of this volume that have clones, as snapshot name (full,
    # `pool/vol@snap`) to the clone paths, oldest snapshot first. Includes
    # snapshots pending deferred destruction.
    def dependents : Hash(String, Array(String))
      cloned_snapshots(snapshots)
    end

    # Snapshots a `rollback(snap, destroy_newer: true)` would destroy that
    # have clones, in the shape of `#dependents`. Empty when the rollback
    # is safe.
    def rollback_blockers(snap : Snapshot | String) : Hash(String, Array(String))
      target = snap.is_a?(Snapshot) ? snap : ZFS.snapshot!(snap.includes?('@') ? snap : "#{name}@#{snap}")
      unless target.dataset_name == name
        raise InvalidError.new("rollback_blockers", "#{target.name} is not a snapshot of #{name}")
      end
      txg = target.createtxg
      cloned_snapshots(snapshots.select { |other| other.createtxg > txg })
    end

    # Promotes the clones of this volume's snapshots until none are left
    # (so the volume can be destroyed without `BusyError`): promoting a
    # clone moves its origin snapshot and all older ones to the clone.
    # Returns the snapshots that moved, at their new location.
    #
    # Before each promotion the names are checked: a clone that already has
    # a snapshot named like one that would move makes the call raise
    # `ExistsError` (nothing is promoted for that clone; earlier clones stay
    # promoted).
    def release_dependents : Array(Snapshot)
      {% if flag?(:freebsd) %}
        moved = [] of Snapshot
        # Each promotion removes at least the clone's origin snapshot from
        # this volume, so the loop ends.
        loop do
          snaps = snapshots
          # Newest cloned snapshot first: one promotion moves all older.
          origin_snap = snaps.reverse.find { |snap| !snap.clones.empty? }
          break unless origin_snap
          clone_name = origin_snap.clones.first
          txg = origin_snap.createtxg
          moving = snaps.select { |snap| snap.createtxg <= txg }.map(&.snapshot_name)
          clone = ZFS.open(clone_name).as(Volume)
          begin
            clash = clone.snapshots.map(&.snapshot_name) & moving
            unless clash.empty?
              raise ExistsError.new("zfs_promote", "cannot promote '#{clone_name}': conflicting snapshot(s) #{clash.join(", ")} (rename them first)")
            end
            clone.promote
          ensure
            clone.close
          end
          moving.each { |short| moved << ZFS.snapshot!("#{clone_name}@#{short}") }
        end
        moved
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Grows the volume to *new_size* (bytes or `"20G"`). Never shrinks:
    # a smaller size raises `InvalidError` (shrinking destroys data); the
    # same size is a no-op. Sizes must be a multiple of `volblocksize`
    # (libzfs rejects others).
    def grow_to(new_size : Int | String) : self
      wanted = ZFS.size_bytes(new_size)
      current = size
      if wanted < current
        raise InvalidError.new("grow_to", "cannot shrink '#{name}' from #{ZFS.format_size(current)} to #{ZFS.format_size(wanted)}")
      end
      set("volsize", wanted.to_s) if wanted > current
      self
    end

    private def cloned_snapshots(list : Array(Snapshot)) : Hash(String, Array(String))
      result = {} of String => Array(String)
      list.each do |snap|
        clones = snap.clones
        result[snap.name] = clones unless clones.empty?
      end
      result
    end
  end
end
