module FreeBSD::ZFS
  # An imported storage pool (`zpool`).
  #
  # ```
  # FreeBSD::ZFS::Pool.all.each do |pool|
  #   puts "#{pool.name}: #{pool.health}, #{FreeBSD::ZFS.format_size(pool.free)} free"
  # end
  # ```
  class Pool
    {% if flag?(:freebsd) %}
      getter name : String
      @handle : LibZFS::ZpoolHandle

      # :nodoc:
      def initialize(@handle : LibZFS::ZpoolHandle)
        @name = String.new(LibZFS.zpool_get_name(@handle))
      end

      # :nodoc:
      def handle : LibZFS::ZpoolHandle
        raise Error.new("zpool_open", "pool #{@name} is closed") if @handle.null?
        @handle
      end

      # :nodoc:
      def self.prop_id(name : String) : Int32?
        id = ZFS.with_catalogue { LibZFS.zpool_name_to_prop(name) }
        id < 0 ? nil : id
      end
    {% else %}
      def name : String
        raise UnsupportedPlatformError.new
      end
    {% end %}

    # Every imported pool, sorted by name.
    def self.all : Array(Pool)
      {% if flag?(:freebsd) %}
        handles = [] of LibZFS::ZpoolHandle
        ZFS.with_handle do |hdl|
          LibZFS.zpool_iter(hdl, ->(zhp : LibZFS::ZpoolHandle, data : Void*) {
            Box(Array(LibZFS::ZpoolHandle)).unbox(data) << zhp
            0
          }, Box.box(handles))
        end
        handles.map { |zhp| new(zhp) }.sort_by!(&.name)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Opens imported pool *name* (also when it is faulted). Raises
    # `NotFoundError` if there is no such pool.
    def self.open(name : String) : Pool
      {% if flag?(:freebsd) %}
        ZFS.check_no_nul!(name)
        ZFS.with_handle do |hdl|
          zhp = LibZFS.zpool_open_canfail(hdl, name)
          raise Error.from_libzfs("zpool_open", hdl, "cannot open '#{name}': no such pool") if zhp.null?
          new(zhp)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Like `.open` but nil when there is no such pool.
    def self.open?(name : String) : Pool?
      open(name)
    rescue NotFoundError
      nil
    end

    def self.exists?(name : String) : Bool
      !open?(name).nil?
    end

    # Describes the pool property *name* (nil if there is none).
    def self.describe(name : String) : PropertyInfo?
      {% if flag?(:freebsd) %}
        ZFS.with_catalogue { prop_id(name).try { |id| info_for(id) } }
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # All visible pool properties, in zpool(8)'s order.
    def self.catalogue : Array(PropertyInfo)
      {% if flag?(:freebsd) %}
        ZFS.with_catalogue { ZFS.collect_props(Kind::Pool.value).map { |id| info_for(id) } }
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    {% if flag?(:freebsd) %}
      private def self.info_for(id : Int32) : PropertyInfo
        PropertyInfo.new(
          name: String.new(LibZFS.zpool_prop_to_name(id)),
          type: PropertyInfo::Type.new(LibZFS.zpool_prop_get_type(id)),
          values: nil, default: nil, kinds: Kind::Pool,
          readonly: LibZFS.zpool_prop_readonly(id) != 0,
          create_only: false, inheritable: false)
      end
    {% end %}

    # --- properties -------------------------------------------------------

    # The value of pool property *name* as `zpool get` prints it
    # (`parsable: true` for raw numbers), or nil. Feature flags
    # (`"feature@lz4_compress"`) and user properties work too.
    def get(name : String, *, parsable : Bool = false) : String?
      property(name, parsable: parsable).try &.value
    end

    def [](name : String) : String
      get(name) || raise InvalidError.new("zpool_get_prop", "#{@name}: no value for property #{name.inspect}")
    end

    def []?(name : String) : String?
      get(name)
    end

    # The value of pool property *name* with its source.
    def property(name : String, *, parsable : Bool = false) : Property?
      {% if flag?(:freebsd) %}
        ZFS.with_handle do
          if id = Pool.prop_id(name)
            native_property(id, name, parsable)
          elsif name.starts_with?("feature@") || name.includes?(':')
            features_and_user(name)
          else
            raise InvalidError.new("zpool_get_prop", "invalid pool property #{name.inspect}")
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # All pool properties with a value (`zpool get all`, without features).
    def properties(*, parsable : Bool = false) : Hash(String, Property)
      {% if flag?(:freebsd) %}
        ZFS.with_handle do
          result = {} of String => Property
          ZFS.collect_props(Kind::Pool.value).each do |id|
            name = String.new(LibZFS.zpool_prop_to_name(id))
            native_property(id, name, parsable).try { |prop| result[name] = prop }
          end
          result
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Sets pool property *name* (`zpool set`).
    def set(name : String, value : Value) : self
      {% if flag?(:freebsd) %}
        ZFS.check_no_nul!(name, "property name")
        ZFS.check_no_nul!(ZFS.value_string(value), "property value")
        ZFS.with_handle do |hdl|
          ZFS.check("zpool_set_prop", hdl, LibZFS.zpool_set_prop(handle, name, ZFS.value_string(value)))
        end
        self
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # `ONLINE`, `DEGRADED`, `FAULTED`, `OFFLINE`, `UNAVAIL`, `REMOVED`, …
    def health : String
      self["health"]
    end

    # True when the pool is `ONLINE`.
    def online? : Bool
      health == "ONLINE"
    end

    # The pool state as libzfs describes it (`"ACTIVE"`, `"EXPORTED"`, …,
    # or the vdev state for an active pool, like `zpool list`).
    def state : String
      {% if flag?(:freebsd) %}
        ZFS.with_handle { String.new(LibZFS.zpool_get_state_str(handle)) }
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def guid : UInt64
      int("guid")
    end

    # Total size in bytes.
    def size : UInt64
      int("size")
    end

    # Allocated bytes.
    def allocated : UInt64
      int("allocated")
    end

    # Free bytes.
    def free : UInt64
      int("free")
    end

    # Percentage of the pool in use.
    def capacity : Int32
      int("capacity").to_i32
    end

    def readonly? : Bool
      get("readonly") == "on"
    end

    # The pool's alternate root, if imported with one.
    def altroot : String?
      get("altroot").presence.try { |root| root == "-" ? nil : root }
    end

    # The pool's root filesystem.
    def root : Filesystem
      ZFS.filesystem(@name)
    end

    # --- status -----------------------------------------------------------

    # The vdev tree (`zpool status`): the root vdev with the pool's
    # top-level vdevs as children.
    def vdevs : Vdev
      {% if flag?(:freebsd) %}
        ZFS.with_handle do |hdl|
          config = config_nvlist
          tree = config.nvlist?("vdev_tree") || raise Error.new("zpool_get_config", "#{@name}: no vdev tree")
          Vdev.from(hdl, handle, tree, @name)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The last or current scrub/resilver, or nil if none ever ran.
    def scan : ScanStatus?
      {% if flag?(:freebsd) %}
        ZFS.with_handle do
          tree = config_nvlist.nvlist?("vdev_tree")
          stats = tree.try &.uint64_array?("scan_stats")
          ScanStatus.from(stats) if stats && stats.size >= 9
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Starts a scrub (`zpool scrub`); returns immediately.
    def scrub : self
      scan_cmd("zpool_scrub", LibZFS::POOL_SCAN_SCRUB, LibZFS::POOL_SCRUB_NORMAL)
    end

    # Pauses a running scrub (`zpool scrub -p`); `#scrub` resumes it.
    def pause_scrub : self
      scan_cmd("zpool_scrub", LibZFS::POOL_SCAN_SCRUB, LibZFS::POOL_SCRUB_PAUSE)
    end

    # Stops a running scrub (`zpool scrub -s`).
    def stop_scrub : self
      scan_cmd("zpool_scrub", LibZFS::POOL_SCAN_NONE, LibZFS::POOL_SCRUB_NORMAL)
    end

    # Re-reads the pool's state and properties from the kernel.
    def refresh : self
      {% if flag?(:freebsd) %}
        ZFS.with_handle do
          missing = 0
          LibZFS.zpool_refresh_stats(handle, pointerof(missing))
        end
        self
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # --- lifecycle --------------------------------------------------------

    # Unmounts all datasets and exports the pool (`zpool export`). The
    # object is closed afterwards.
    def export(*, force : Bool = false) : Nil
      {% if flag?(:freebsd) %}
        ZFS.with_handle do |hdl|
          ZFS.check("zpool_disable_datasets", hdl, LibZFS.zpool_disable_datasets(handle, force ? 1 : 0))
          ZFS.check("zpool_export", hdl, LibZFS.zpool_export(handle, force ? 1 : 0, "zpool export #{@name}"))
        end
        close
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Unmounts all datasets and destroys the pool (`zpool destroy`). All
    # data in it is lost. The object is closed afterwards.
    def destroy(*, force : Bool = false) : Nil
      {% if flag?(:freebsd) %}
        ZFS.with_handle do |hdl|
          ZFS.check("zpool_disable_datasets", hdl, LibZFS.zpool_disable_datasets(handle, force ? 1 : 0))
          ZFS.check("zpool_destroy", hdl, LibZFS.zpool_destroy(handle, "zpool destroy #{@name}"))
        end
        close
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def close : Nil
      {% if flag?(:freebsd) %}
        unless @handle.null?
          LibZFS.zpool_close(@handle)
          @handle = LibZFS::ZpoolHandle.null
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

    def ==(other : Pool) : Bool
      name == other.name
    end

    def hash(hasher)
      name.hash(hasher)
    end

    def to_s(io : IO) : Nil
      io << @name
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::ZFS::Pool " << @name << '>'
    end

    private def int(name : String) : UInt64
      (get(name, parsable: true) || raise InvalidError.new("zpool_get_prop", "#{@name}: no value for #{name}")).to_u64
    end

    {% if flag?(:freebsd) %}
      private def scan_cmd(op : String, func : Int32, cmd : Int32) : self
        ZFS.with_handle do |hdl|
          ZFS.check(op, hdl, LibZFS.zpool_scan(handle, func, cmd))
        end
        self
      end

      private def config_nvlist : NvList
        ptr = LibZFS.zpool_get_config(handle, Pointer(LibNvpair::Nvlist).null)
        raise Error.new("zpool_get_config", "#{@name}: no configuration") if ptr.null?
        NvList.new(ptr, false)
      end

      private def native_property(id : Int32, name : String, parsable : Bool) : Property?
        buf = Bytes.new(LibZFS::ZFS_MAXPROPLEN)
        src = 0
        return nil unless LibZFS.zpool_get_prop(handle, id, buf, buf.size, pointerof(src), parsable ? 1 : 0) == 0
        Property.new(name, String.new(buf.to_unsafe), Source.from_zprop(src))
      end

      private def features_and_user(name : String) : Property?
        buf = Bytes.new(LibZFS::ZFS_MAXPROPLEN)
        if name.starts_with?("feature@")
          return nil unless LibZFS.zpool_prop_get_feature(handle, name, buf, buf.size) == 0
          Property.new(name, String.new(buf.to_unsafe), Source::Local)
        else
          src = 0
          return nil unless LibZFS.zpool_get_userprop(handle, name, buf, buf.size, pointerof(src)) == 0
          value = String.new(buf.to_unsafe)
          value == "-" ? nil : Property.new(name, value, Source.from_zprop(src))
        end
      end
    {% end %}
  end

  # One node of a pool's vdev tree.
  struct Vdev
    # `root`, `mirror`, `raidz`, `disk`, `file`, …
    getter type : String
    # The name `zpool status` shows (`mirror-0`, `ada1`, `/tmp/disk.img`).
    getter name : String
    # Device path for leaf vdevs.
    getter path : String?
    # `ONLINE`, `DEGRADED`, `FAULTED`, `OFFLINE`, …
    getter state : String
    getter children : Array(Vdev)
    # Read, write and checksum error counts.
    getter read_errors : UInt64
    getter write_errors : UInt64
    getter checksum_errors : UInt64

    def initialize(@type, @name, @path, @state, @children, @read_errors = 0_u64,
                   @write_errors = 0_u64, @checksum_errors = 0_u64)
    end

    # Leaf devices below (or at) this vdev.
    def leaves : Array(Vdev)
      children.empty? ? [self] : children.flat_map(&.leaves)
    end

    {% if flag?(:freebsd) %}
      # vdev_stat_t: vs_timestamp, vs_state, vs_aux, vs_alloc, vs_space,
      # vs_dspace, vs_rsize, vs_esize, vs_ops[6], vs_bytes[6],
      # vs_read_errors, vs_write_errors, vs_checksum_errors, …
      private STAT_STATE    =  1
      private STAT_AUX      =  2
      private STAT_RERRORS  = 20
      private STAT_WERRORS  = 21
      private STAT_CKERRORS = 22

      # :nodoc:
      def self.from(hdl, zhp, nv : NvList, pool_name : String) : Vdev
        type = nv.string?("type") || "unknown"
        name = if type == "root"
                 pool_name
               else
                 ptr = LibZFS.zpool_vdev_name(hdl, zhp, nv.ptr, LibZFS::VDEV_NAME_TYPE_ID)
                 ptr.null? ? (nv.string?("path") || type) : String.new(ptr).tap { LibC.free(ptr.as(Void*)) }
               end
        stats = nv.uint64_array?("vdev_stats")
        state = if stats && stats.size > STAT_AUX
                  String.new(LibZFS.zpool_state_to_name(stats[STAT_STATE].to_i32, stats[STAT_AUX].to_i32))
                else
                  "UNKNOWN"
                end
        errors = ->(index : Int32) { stats && stats.size > index ? stats[index] : 0_u64 }
        children = nv.nvlist_array("children").map { |child| from(hdl, zhp, child, pool_name) }
        new(type, name, nv.string?("path"), state, children,
          errors.call(STAT_RERRORS), errors.call(STAT_WERRORS), errors.call(STAT_CKERRORS))
      end
    {% end %}
  end

  # Progress of a pool's last or current scrub / resilver.
  struct ScanStatus
    enum Function
      None
      Scrub
      Resilver
      ErrorScrub
    end

    enum State
      None
      Scanning
      Finished
      Canceled
      ErrorScrubbing
    end

    getter function : Function
    getter state : State
    getter started_at : Time?
    getter finished_at : Time?
    # Bytes to scan in total and examined so far.
    getter to_examine : UInt64
    getter examined : UInt64
    getter errors : UInt64

    def initialize(@function, @state, @started_at, @finished_at, @to_examine, @examined, @errors)
    end

    def scanning? : Bool
      state.scanning?
    end

    def finished? : Bool
      state.finished?
    end

    # :nodoc:
    def self.from(stats : Slice(UInt64)) : ScanStatus
      time = ->(value : UInt64) { value == 0 ? nil : Time.unix(value.to_i64) }
      new(Function.from_value?(stats[0].to_i32) || Function::None,
        State.from_value?(stats[1].to_i32) || State::None,
        time.call(stats[2]), time.call(stats[3]), stats[4], stats[5], stats[8])
    end
  end
end
