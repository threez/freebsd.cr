module FreeBSD::ZFS
  # Declarative pool layout and properties for `Pool.create`:
  #
  # ```
  # FreeBSD::ZFS::Pool.create "tank" do
  #   mirror "/dev/ada1", "/dev/ada2"
  #   mirror "/dev/ada3", "/dev/ada4"
  #   log "/dev/nvd0"
  #   cache "/dev/nvd1"
  #   spare "/dev/ada5"
  #
  #   ashift 12
  #   autoexpand
  #   comment "main storage"
  #   altroot "/mnt"
  #
  #   filesystem do # properties of the root dataset (`zpool create -O`)
  #     compression :lz4
  #     atime false
  #   end
  # end
  # ```
  #
  # Devices are paths to disks (`/dev/ada1`, or just `ada1`) or to
  # pre-allocated regular files (absolute paths), which are handy for
  # tests. Each `vdev`/`mirror`/`raidz` call adds a top-level vdev.
  class PoolSpec
    # A leaf device or a group of them.
    record VdevSpec, type : String, path : String? = nil, children : Array(VdevSpec) = [] of VdevSpec,
      parity : Int32? = nil, bias : String? = nil

    getter vdevs = [] of VdevSpec
    getter logs = [] of VdevSpec
    getter caches = [] of VdevSpec
    getter spares = [] of VdevSpec
    getter filesystem_properties = Properties.new

    def initialize
      @props = [] of {String, String}
    end

    # Pool properties in zpool(8) syntax.
    def properties : Array({String, String})
      @props.dup
    end

    def [](name : String) : String?
      @props.find { |key, _| key == name }.try &.[1]
    end

    # --- layout -----------------------------------------------------------

    # Stripes the devices as individual top-level vdevs (`zpool create tank a b`).
    def vdev(*devices : String | Path) : self
      devices.each { |device| @vdevs << leaf(device) }
      self
    end

    # A mirror of the devices.
    def mirror(*devices : String | Path) : self
      @vdevs << group("mirror", devices)
      self
    end

    # A raidz group with *parity* 1–3 (`raidz`, `raidz2`, `raidz3`).
    def raidz(*devices : String | Path, parity : Int32 = 1) : self
      raise InvalidError.new("zpool_create", "raidz parity must be 1..3") unless 1 <= parity <= 3
      raise InvalidError.new("zpool_create", "raidz#{parity} needs at least #{parity + 1} devices") if devices.size <= parity
      @vdevs << group("raidz", devices, parity: parity)
      self
    end

    # Separate intent-log devices; several devices form a mirror with
    # `mirror: true`, otherwise each is its own log vdev.
    def log(*devices : String | Path, mirror : Bool = false) : self
      add_biased(@logs, "log", devices, mirror)
    end

    # L2ARC cache devices.
    def cache(*devices : String | Path) : self
      devices.each { |device| @caches << leaf(device) }
      self
    end

    # Hot spares.
    def spare(*devices : String | Path) : self
      devices.each { |device| @spares << leaf(device) }
      self
    end

    # Special allocation class (metadata, small blocks) devices.
    def special(*devices : String | Path, mirror : Bool = true) : self
      add_biased(@vdevs, "special", devices, mirror)
    end

    # --- pool properties --------------------------------------------------

    # Any pool property by name (`"feature@zstd_compress"`, `"autotrim"`).
    # Every feature the kernel supports is enabled unless `version` is set
    # (or `compatibility` limits the set); `prop "feature@x", "disabled"`
    # leaves one out.
    def prop(name : String, value : Value) : self
      set(name, ZFS.value_string(value))
    end

    # `ashift` (9–16; 12 for 4K-sector disks).
    def ashift(value : Int) : self
      set("ashift", value.to_s)
    end

    # `autoexpand`.
    def autoexpand(value : Bool = true) : self
      set("autoexpand", ZFS.value_string(value))
    end

    # `autotrim`.
    def autotrim(value : Bool = true) : self
      set("autotrim", ZFS.value_string(value))
    end

    # `autoreplace`.
    def autoreplace(value : Bool = true) : self
      set("autoreplace", ZFS.value_string(value))
    end

    # `comment`.
    def comment(text : String) : self
      set("comment", text)
    end

    # `failmode`: `:wait`, `:continue` or `:panic`.
    def failmode(mode : Symbol | String) : self
      set("failmode", mode.to_s)
    end

    # Imports the pool under *path* (`altroot`; also sets `cachefile=none`
    # like `zpool create -R`).
    def altroot(path : String | Path) : self
      set("altroot", path.to_s)
      set("cachefile", "none") unless self["cachefile"]
      self
    end

    # `cachefile` (`:none` to not record the pool in zpool.cache).
    def cachefile(path : String | Path | Symbol) : self
      set("cachefile", path.to_s)
    end

    # Root dataset mountpoint (`zpool create -m`).
    def mountpoint(path : String | Path | Symbol) : self
      @filesystem_properties.mountpoint(path)
      self
    end

    # Properties of the pool's root filesystem (`zpool create -O`, see
    # `Properties`).
    def filesystem(&) : self
      with @filesystem_properties yield @filesystem_properties
      self
    end

    private def set(name : String, value : String) : self
      @props.reject! { |key, _| key == name }
      @props << {name, value}
      self
    end

    # The paths of every leaf device in the spec (data, log, cache, spare).
    def device_paths : Array(String)
      (@vdevs + @logs + @caches + @spares).flat_map { |spec| spec.children.empty? ? [spec] : spec.children }
        .compact_map(&.path)
    end

    private def leaf(device : String | Path) : VdevSpec
      path = device.to_s
      raise InvalidError.new("zpool_create", "device name contains a NUL byte") if path.byte_index(0_u8)
      raise InvalidError.new("zpool_create", "device name is empty") if path.empty?
      if path.split('/').includes?("..")
        raise InvalidError.new("zpool_create", "device name #{path.inspect} must not contain '..'")
      end
      path = "/dev/#{path}" unless path.starts_with?('/')
      type = File.file?(path) ? "file" : "disk"
      VdevSpec.new(type, path)
    end

    private def group(type : String, devices, parity : Int32? = nil, bias : String? = nil) : VdevSpec
      raise InvalidError.new("zpool_create", "#{type} needs at least two devices") if devices.size < 2
      VdevSpec.new(type, children: devices.map { |device| leaf(device) }.to_a, parity: parity, bias: bias)
    end

    private def add_biased(list : Array(VdevSpec), bias : String, devices, mirror : Bool) : self
      if mirror && devices.size > 1
        list << group("mirror", devices, bias: bias)
      else
        devices.each { |device| list << leaf(device).copy_with(bias: bias) }
      end
      self
    end

    {% if flag?(:freebsd) %}
      # :nodoc:
      # The `nvroot` nvlist zpool_create expects, as zpool(8) builds it.
      def nvroot : NvList
        raise InvalidError.new("zpool_create", "a pool needs at least one vdev") if @vdevs.empty?
        root = NvList.new
        root["type"] = "root"
        top = (@vdevs + @logs).map { |spec| top_level(spec) }
        root["children"] = top
        root["l2cache"] = @caches.map { |spec| leaf_nv(spec) } unless @caches.empty?
        root["spares"] = @spares.map { |spec| leaf_nv(spec) } unless @spares.empty?
        root
      end

      private def top_level(spec : VdevSpec) : NvList
        nv = spec.children.empty? ? leaf_nv(spec) : NvList.new
        unless spec.children.empty?
          nv["type"] = spec.type
          nv["children"] = spec.children.map { |child| leaf_nv(child) }
        end
        nv["is_log"] = spec.bias == "log" ? 1_u64 : 0_u64
        if bias = spec.bias
          nv["alloc_bias"] = bias
        end
        if parity = spec.parity
          nv["nparity"] = parity.to_u64
        end
        nv
      end

      private def leaf_nv(spec : VdevSpec) : NvList
        nv = NvList.new
        nv["type"] = spec.type
        nv["path"] = spec.path.not_nil!
        nv["whole_disk"] = 0_u64 if spec.type == "disk"
        nv
      end
    {% end %}
  end

  class Pool
    # Creates pool *name* (`zpool create`) from the DSL (see `PoolSpec`)
    # and mounts its root filesystem unless `mount: false`.
    #
    # Like `zpool create` without `-f`, it first asks libzfs (`zpool_in_use`)
    # whether a device already carries the label of another pool (active,
    # exported, spare or cache device) and raises `BusyError` instead of
    # overwriting it; `force: true` skips the check. The same check refuses a
    # block device that is a mount source or active swap, or whose partition
    # parent or child (`ada0` / `ada0p2`, `ada0p2.eli`) is (see
    # `Pool.in_use_reasons`); regular files are not checked that way. A
    # device that is only a consumer of another GEOM provider with an
    # unrelated name (a `mirror/gm0` member) is not detected.
    #
    # ```
    # pool = FreeBSD::ZFS::Pool.create "scratch" do
    #   vdev "/var/tmp/scratch.img" # a pre-allocated file
    #   mountpoint "/scratch"
    # end
    # ```
    def self.create(name : String, *, mount : Bool = true, force : Bool = false, &) : Pool
      spec = PoolSpec.new
      with spec yield spec
      create(name, spec, mount: mount, force: force)
    end

    # :ditto:
    def self.create(name : String, spec : PoolSpec, *, mount : Bool = true, force : Bool = false) : Pool
      {% if flag?(:freebsd) %}
        ZFS.check_no_nul!(name)
        unless force
          refuse_devices_in_use(spec)
          refuse_busy_devices(spec)
        end
        nvroot = spec.nvroot
        pool_props = Pool.with_default_features(spec.properties)
        props = pool_props.empty? ? nil : NvList.strings(pool_props)
        fsprops_list = spec.filesystem_properties.to_a
        fsprops = fsprops_list.empty? ? nil : NvList.strings(fsprops_list)
        begin
          ZFS.with_handle do |hdl|
            ret = LibZFS.zpool_create(hdl, name, nvroot.ptr, props.try(&.ptr) || LibNvpair::Nvlist.null,
              fsprops.try(&.ptr) || LibNvpair::Nvlist.null)
            ZFS.check("zpool_create", hdl, ret)
          end
        ensure
          nvroot.free
          props.try &.free
          fsprops.try &.free
        end
        ZFS.automount(ZFS.open(name)) if mount
        open(name)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Why *path* must not be handed to `zpool create`: it (or its partition
    # parent or child) is one of *mount_sources* (`MountPoint#from`) or
    # *swap_devices* (`SwapDevice#name`). Empty when nothing holds it. Pure:
    # `create` feeds it the live mount and swap tables. A regular file or a
    # path outside `/dev` has no reasons.
    def self.in_use_reasons(path : String, mount_sources : Enumerable(String), swap_devices : Enumerable(String)) : Array(String)
      return [] of String unless path.starts_with?("/dev/")
      reasons = [] of String
      mount_sources.each do |source|
        reasons << "#{source} is mounted" if related_device?(path, source)
      end
      swap_devices.each do |swap|
        reasons << "#{swap} is active swap" if related_device?(path, swap)
      end
      reasons.uniq
    end

    # True when *a* and *b* name the same device node, or one is a
    # partition/slice/label-derived child of the other (`ada0` and
    # `ada0p2`, `ada0s1a`, `ada0p2.eli`).
    protected def self.related_device?(a : String, b : String) : Bool
      a == b || derived_device?(a, b) || derived_device?(b, a)
    end

    private def self.derived_device?(child : String, base : String) : Bool
      return false unless child.size > base.size && child.starts_with?(base)
      rest = child[base.size..]
      # A BSD label letter (`ada0s1` / `ada0s1a`) only follows a digit.
      return true if rest.size == 1 && rest.matches?(/[a-h]/) && base[-1].ascii_number?
      rest.matches?(/\A(?:[ps]\d+[a-h]?|\.[a-z]+)+\z/)
    end

    # A pool found on devices but not imported (see `Pool.importable`).
    record Importable, name : String, guid : UInt64, state : String, health : String

    # Pools that can be imported from the devices in *directories*
    # (`zpool import` without arguments). File-backed pools are found by
    # passing the directory that holds the files. `destroyed: true` lists
    # destroyed pools instead (`zpool import -D`).
    def self.importable(directories : Enumerable(String) = ["/dev"], *, destroyed : Bool = false) : Array(Importable)
      {% if flag?(:freebsd) %}
        search(directories, nil, destroyed) do |pools|
          result = [] of Importable
          pools.each do |pool_name, config|
            next unless config.is_a?(NvList)
            result << importable_from(pool_name, config)
          end
          result.sort_by!(&.name)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Imports pool *pool* (a name or guid) found on the devices in
    # *directories* (`zpool import`). *new_name* renames it on import and
    # *altroot* mounts everything below a different root (`-R`; the pool is
    # then not added to the cache file either).
    #
    # **The pool's metadata is input from whoever made the disk.** It names
    # the mountpoint of every dataset (`/etc`, `/boot` ...), and `zpool
    # import` mounts them there. So unless *trusted* is true: datasets are
    # only mounted when an *altroot* confines them (`mount:` nil means
    # `altroot` given or *trusted*), `mount: true` without *altroot* raises
    # `ArgumentError`, the cache file is not written, and mounted datasets
    # get *mount_options* (default `nosuid`). `readonly: true` imports the
    # pool read-only (`-o readonly=on`). Without altroot and *trusted* the
    # pool is imported but not mounted: inspect it, then `Filesystem#mount`.
    # *properties* are extra pool properties (`-o`). `trusted: true` is the
    # old behaviour (what `zpool import` does).
    #
    # ```
    # pool = FreeBSD::ZFS::Pool.import("backup", ["/dev/gpt"], altroot: "/mnt/backup", readonly: true)
    # own = FreeBSD::ZFS::Pool.import("tank", ["/dev/gpt"], trusted: true)
    # ```
    def self.import(pool : String | UInt64, directories : Enumerable(String) = ["/dev"], *,
                    new_name : String? = nil, altroot : String? = nil, mount : Bool? = nil,
                    destroyed : Bool = false, trusted : Bool = false, readonly : Bool = false,
                    properties : Hash | NamedTuple | Properties? = nil, mount_options : String? = nil) : Pool
      plan = import_plan(altroot: altroot, mount: mount, trusted: trusted, readonly: readonly,
        properties: properties, mount_options: mount_options)
      directories = directories.to_a
      directories.each { |directory| ZFS.check_no_nul!(directory, "directory") }
      ZFS.check_no_nul!(pool) if pool.is_a?(String)
      ZFS.check_no_nul!(new_name) if new_name
      {% if flag?(:freebsd) %}
        imported = search(directories, pool.is_a?(String) ? pool : nil, destroyed) do |pools|
          match = nil
          pools.each do |pool_name, config|
            next unless config.is_a?(NvList)
            hit = pool.is_a?(String) ? pool_name == pool : config.uint64?("pool_guid") == pool
            match = {pool_name, config} if hit
            break if hit
          end
          found_name, config = match || raise NotFoundError.new("zpool_import", "cannot import '#{pool}': no such pool available")
          target = new_name || found_name
          props = plan.properties.empty? ? nil : NvList.strings(plan.properties)
          begin
            ZFS.with_handle do |hdl|
              ret = LibZFS.zpool_import_props(hdl, config.ptr, ZFS.cstr(new_name),
                props.try(&.ptr) || LibNvpair::Nvlist.null, LibZFS::ZFS_IMPORT_NORMAL)
              ZFS.check("zpool_import", hdl, ret)
            end
          ensure
            props.try &.free
          end
          target
        end
        result = open(imported)
        if plan.mount
          ZFS.with_handle do |hdl|
            ZFS.check("zpool_enable_datasets", hdl,
              LibZFS.zpool_enable_datasets(result.handle, ZFS.cstr(plan.mount_options), 0, 1))
          end
        end
        result
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # What `import` hands to libzfs.
    record ImportPlan, properties : Array({String, String}), mount : Bool, mount_options : String?

    # Works out the safe parameters of an import (pure, no libzfs; used by
    # `import`, see there for the rules). Raises `ArgumentError` for
    # `mount: true` without an *altroot* on an untrusted pool.
    def self.import_plan(*, altroot : String? = nil, mount : Bool? = nil, trusted : Bool = false, readonly : Bool = false,
                         properties : Hash | NamedTuple | Properties? = nil, mount_options : String? = nil) : ImportPlan
      props = import_properties(altroot, trusted, readonly, properties)
      if mount && !altroot && !trusted
        raise ArgumentError.new("mounting an imported pool needs altroot: (or trusted: true): its datasets name their own mountpoints")
      end
      mounted = mount.nil? ? (!altroot.nil? || trusted) : mount
      options = mount_options || (trusted ? nil : "nosuid")
      ZFS.check_no_nul!(options, "mount options") if options
      ImportPlan.new(props, mounted, options)
    end

    private def self.import_properties(altroot : String?, trusted : Bool, readonly : Bool,
                                       properties : Hash | NamedTuple | Properties?) : Array({String, String})
      given = case properties
              when Properties then properties.to_a
              when Nil        then [] of {String, String}
              else                 ZFS.normalize(properties)
              end
      props = [] of {String, String}
      if altroot
        props << {"altroot", ZFS.check_no_nul!(altroot, "altroot")}
      end
      props << {"cachefile", "none"} if altroot || !trusted
      props << {"readonly", "on"} if readonly
      given.each do |key, value|
        props.reject! { |name, _| name == key }
        props << {key, value}
      end
      props.each do |key, value|
        ZFS.check_no_nul!(key, "property name")
        ZFS.check_no_nul!(value, "property value")
      end
      props
    end

    {% if flag?(:freebsd) %}
      # Runs zpool_search_import over *directories* and yields the
      # name -> config nvlist pairs (freed afterwards).
      private def self.search(directories : Enumerable(String), name : String?, destroyed : Bool, &)
        dirs = directories.to_a
        paths = dirs.map(&.to_unsafe)
        ZFS.with_handle do |hdl|
          args = LibZutil::ImportArgs.new
          args.path = paths.to_unsafe
          args.paths = paths.size
          args.poolname = name ? name.to_unsafe : Pointer(LibC::Char).null
          args.can_be_active = 0
          args.scan = 1
          args.do_destroyed = destroyed ? 1 : 0
          lpch = LibZutil::LibpcHandle.new
          lpch.lpc_lib_handle = hdl.as(Void*)
          lpch.lpc_ops = pointerof(LibZFS.libzfs_config_ops)
          lpch.lpc_printerr = 0
          ptr = LibZutil.zpool_search_import(pointerof(lpch), pointerof(args))
          if ptr.null?
            if lpch.lpc_error != 0
              desc = String.new(LibZutil.libpc_error_description(pointerof(lpch)))
              raise SystemError.new("zpool_search_import", "zpool_search_import: #{desc}", lpch.lpc_error)
            end
            next yield({} of String => NvList)
          end
          pools = NvList.new(ptr, true)
          begin
            entries = {} of String => NvList
            pools.each { |key, value| entries[key] = value if value.is_a?(NvList) }
            yield entries
          ensure
            pools.free
          end
        end
      end

      # Raises `BusyError` when libzfs finds another pool's label on a device
      # of *spec* (what zpool(8) refuses without `-f`).
      private def self.refuse_devices_in_use(spec : PoolSpec) : Nil
        ZFS.with_handle do |hdl|
          spec.device_paths.each do |path|
            fd = LibC.open(path, LibC::O_RDONLY | LibC::O_CLOEXEC)
            next if fd < 0 # zpool_create reports a missing or unreadable device
            begin
              state = 0
              owner = Pointer(LibC::Char).null
              inuse = 0
              next unless LibZFS.zpool_in_use(hdl, fd, pointerof(state), pointerof(owner), pointerof(inuse)) == 0 && inuse != 0
              holder = owner.null? ? "another pool" : String.new(owner).tap { LibC.free(owner.as(Void*)) }
              raise BusyError.new("zpool_create", "#{path} is in use by #{holder} (force: true overrides)")
            ensure
              LibC.close(fd)
            end
          end
        end
      end

      # Raises `BusyError` when a block-device leaf of *spec* is a mount
      # source or swap device (or its partition parent or child is).
      private def self.refuse_busy_devices(spec : PoolSpec) : Nil
        devices = spec.device_paths.select(&.starts_with?("/dev/")).reject { |path| File.file?(path) }
        return if devices.empty?
        sources = Mount.all.map(&.from).select(&.starts_with?("/dev/"))
        swaps = Host.swap_devices.map(&.name)
        devices.each do |path|
          resolved = File.realpath(path) rescue path
          reasons = in_use_reasons(path, sources, swaps) | in_use_reasons(resolved, sources, swaps)
          next if reasons.empty?
          raise BusyError.new("zpool_create", "#{path} is in use: #{reasons.join(", ")} (force: true overrides)")
        end
      end

      private def self.importable_from(name : String, config : NvList) : Importable
        guid = config.uint64?("pool_guid") || 0_u64
        state = case config.uint64?("state")
                when 0 then "ACTIVE"
                when 1 then "EXPORTED"
                when 2 then "DESTROYED"
                when 3 then "SPARE"
                when 4 then "L2CACHE"
                when 5 then "UNINITIALIZED"
                else        "UNAVAIL"
                end
        health = "UNKNOWN"
        if (tree = config.nvlist?("vdev_tree")) && (stats = tree.uint64_array?("vdev_stats")) && stats.size > 2
          health = String.new(LibZFS.zpool_state_to_name(stats[1].to_i32, stats[2].to_i32))
        end
        Importable.new(name, guid, state, health)
      end
    {% end %}
  end
end
