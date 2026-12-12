module FreeBSD::ZFS
  {% if flag?(:freebsd) %}
    @@handle : LibZFS::LibzfsHandle? = nil
    @@lock = Mutex.new(:reentrant)
    @@catalogue = false

    # Runs the block with the process-wide libzfs handle (created on first
    # use with `libzfs_init`, which also loads the zfs kernel module when
    # running as root). libzfs handles are not thread-safe and keep the
    # last error per handle, so every libzfs call goes through this lock.
    # :nodoc:
    def self.with_handle(&)
      @@lock.synchronize { yield handle! }
    end

    private def self.handle! : LibZFS::LibzfsHandle
      if hdl = @@handle
        return hdl
      end
      hdl = LibZFS.libzfs_init
      if hdl.null?
        raise Error.from_errno("libzfs_init", Errno.value, "/dev/zfs")
      end
      unless ioctl_version_known?
        LibZFS.libzfs_fini(hdl)
        raise SystemError.new("libzfs_init", "libzfs_init: the zfs kernel module is not visible (vfs.zfs.version.ioctl), e.g. inside a jail without ZFS access")
      end
      LibZFS.libzfs_print_on_error(hdl, 0)
      @@catalogue = true
      @@handle = hdl
    end

    # libzfs_core terminates the process (errx) on its first ioctl when
    # vfs.zfs.version.ioctl is unreadable or unknown.
    private def self.ioctl_version_known? : Bool
      version = 0
      size = LibC::SizeT.new(sizeof(Int32))
      return false unless LibZFS.sysctlbyname("vfs.zfs.version.ioctl", pointerof(version).as(Void*), pointerof(size), Pointer(Void).null, 0) == 0
      version == LibZFS::ZFS_IOCVER_OZFS
    end

    # Property catalogue lookups (`zfs_name_to_prop`, …) need the static
    # property tables, which `libzfs_init` fills. Without a handle (e.g. no
    # access to /dev/zfs) they can be filled directly.
    # :nodoc:
    def self.with_catalogue(&)
      @@lock.synchronize do
        unless @@catalogue
          LibZFS.zfs_prop_init
          LibZFS.zpool_prop_init
          LibZFS.zpool_feature_init
          @@catalogue = true
        end
        yield
      end
    end
  {% else %}
    # :nodoc:
    def self.with_handle(&)
      raise UnsupportedPlatformError.new
      yield Pointer(Void).null
    end

    # :nodoc:
    def self.with_catalogue(&)
      raise UnsupportedPlatformError.new
      yield
    end
  {% end %}

  # True when libzfs can be initialized: running on FreeBSD with access
  # to /dev/zfs and a loaded (or loadable) zfs kernel module.
  def self.available? : Bool
    with_handle { true }
  rescue Error
    false
  end

  # :nodoc:
  def self.cstr(str : String?) : LibC::Char*
    str ? str.to_unsafe : Pointer(LibC::Char).null
  end

  # Raises the handle's last error for *op* unless *ret* is zero.
  # :nodoc:
  def self.check(op : String, hdl, ret : Int) : Nil
    raise Error.from_libzfs(op, hdl) unless ret == 0
  end

  {% if flag?(:freebsd) %}
    # Minimal owner of a libnvpair nvlist (the Solaris nvlist libzfs takes).
    # Only what the bindings need: string/uint64/nvlist(-array) values in,
    # walking string/uint64/nvlist values out.
    # :nodoc:
    class NvList
      getter ptr : LibNvpair::Nvlist

      def initialize
        ptr = uninitialized LibNvpair::Nvlist
        if LibNvpair.nvlist_alloc(pointerof(ptr), LibNvpair::NV_UNIQUE_NAME, 0) != 0
          raise Error.from_errno("nvlist_alloc", Errno::ENOMEM)
        end
        @ptr = ptr
        @owned = true
      end

      # Wraps an nvlist owned by someone else (not freed by `free`).
      def initialize(@ptr : LibNvpair::Nvlist, @owned : Bool)
      end

      # Builds a list of string values.
      def self.strings(pairs : Enumerable({String, String})) : NvList
        nvl = new
        pairs.each { |key, value| nvl[key] = value }
        nvl
      end

      def []=(key : String, value : String) : String
        check LibNvpair.nvlist_add_string(@ptr, key, value)
        value
      end

      def []=(key : String, value : UInt64) : UInt64
        check LibNvpair.nvlist_add_uint64(@ptr, key, value)
        value
      end

      def []=(key : String, value : NvList) : NvList
        check LibNvpair.nvlist_add_nvlist(@ptr, key, value.ptr) # copies
        value
      end

      def []=(key : String, values : Array(NvList)) : Array(NvList)
        ptrs = values.map(&.ptr)
        check LibNvpair.nvlist_add_nvlist_array(@ptr, key, ptrs.to_unsafe, ptrs.size.to_u32) # copies
        values
      end

      def string?(key : String) : String?
        value = Pointer(LibC::Char).null
        return nil unless LibNvpair.nvlist_lookup_string(@ptr, key, pointerof(value)) == 0
        String.new(value)
      end

      def uint64?(key : String) : UInt64?
        value = 0_u64
        return nil unless LibNvpair.nvlist_lookup_uint64(@ptr, key, pointerof(value)) == 0
        value
      end

      def uint64_array?(key : String) : Slice(UInt64)?
        values = Pointer(UInt64).null
        count = 0_u32
        return nil unless LibNvpair.nvlist_lookup_uint64_array(@ptr, key, pointerof(values), pointerof(count)) == 0
        Slice.new(values, count.to_i, read_only: true)
      end

      # A nested nvlist; borrowed (lives as long as this list).
      def nvlist?(key : String) : NvList?
        value = uninitialized LibNvpair::Nvlist
        return nil unless LibNvpair.nvlist_lookup_nvlist(@ptr, key, pointerof(value)) == 0
        NvList.new(value, false)
      end

      def nvlist_array(key : String) : Array(NvList)
        values = Pointer(LibNvpair::Nvlist).null
        count = 0_u32
        return [] of NvList unless LibNvpair.nvlist_lookup_nvlist_array(@ptr, key, pointerof(values), pointerof(count)) == 0
        Array.new(count.to_i) { |i| NvList.new(values[i], false) }
      end

      # Yields every pair's name and its value when it is a string, uint64
      # or nvlist (other types yield nil).
      def each(& : String, String | UInt64 | NvList | Nil ->) : Nil
        pair = LibNvpair.nvlist_next_nvpair(@ptr, LibNvpair::Nvpair.null)
        until pair.null?
          name = String.new(LibNvpair.nvpair_name(pair))
          value = case LibNvpair.nvpair_type(pair)
                  when LibNvpair::DATA_TYPE_STRING
                    str = Pointer(LibC::Char).null
                    LibNvpair.nvpair_value_string(pair, pointerof(str))
                    String.new(str)
                  when LibNvpair::DATA_TYPE_UINT64
                    num = 0_u64
                    LibNvpair.nvpair_value_uint64(pair, pointerof(num))
                    num
                  when LibNvpair::DATA_TYPE_NVLIST
                    sub = uninitialized LibNvpair::Nvlist
                    LibNvpair.nvpair_value_nvlist(pair, pointerof(sub))
                    NvList.new(sub, false)
                  end
          yield name, value
          pair = LibNvpair.nvlist_next_nvpair(@ptr, pair)
        end
      end

      def free : Nil
        if @owned && !@ptr.null?
          LibNvpair.nvlist_free(@ptr)
        end
        @ptr = LibNvpair::Nvlist.null
      end

      def finalize
        free
      end

      private def check(ret : Int32) : Nil
        raise Error.from_errno("nvlist_add", Errno.new(ret)) unless ret == 0
      end
    end
  {% end %}
end
