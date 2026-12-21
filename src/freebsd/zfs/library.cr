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
      (Sysctl.get_i64("vfs.zfs.version.ioctl") rescue nil) == LibZFS::ZFS_IOCVER_OZFS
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
    str ? check_no_nul!(str).to_unsafe : Pointer(LibC::Char).null
  end

  # Raises the handle's last error for *op* unless *ret* is zero.
  # :nodoc:
  def self.check(op : String, hdl, ret : Int) : Nil
    raise Error.from_libzfs(op, hdl) unless ret == 0
  end

  # A value read from a kernel nvlist: channel program results
  # (`ZFS.program`) and pool events (`ZFS::Event`). Lua tables and nested
  # nvlists become hashes, numeric arrays become arrays, a bare flag
  # (`DATA_TYPE_BOOLEAN`) becomes `true`.
  alias NvValue = Bool | Int64 | UInt64 | Float64 | String? | Array(NvValue) | Hash(String, NvValue)

  {% if flag?(:freebsd) %}
    # Minimal owner of a libnvpair nvlist (the Solaris nvlist libzfs takes).
    # Only what the bindings need: string/uint64/nvlist(-array) values in,
    # walking string/uint64/nvlist values out.
    # :nodoc:
    class NvList
      MAX_DEPTH = 32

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
        ZFS.check_no_nul!(key, "nvlist key")
        ZFS.check_no_nul!(value, "nvlist value")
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
                    str.null? ? nil : String.new(str)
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

      def []=(key : String, values : Array(String)) : Array(String)
        ptrs = values.map(&.to_unsafe)
        check LibNvpair.nvlist_add_string_array(@ptr, key, ptrs.to_unsafe, ptrs.size.to_u32)
        values
      end

      def []=(key : String, value : Bool) : Bool
        check LibNvpair.nvlist_add_boolean_value(@ptr, key, value ? 1 : 0)
        value
      end

      def []=(key : String, value : Int64) : Int64
        check LibNvpair.nvlist_add_int64(@ptr, key, value)
        value
      end

      # Adds a bare name (`DATA_TYPE_BOOLEAN`), as lzc calls take for sets.
      def add_flag(key : String) : Nil
        check LibNvpair.nvlist_add_boolean(@ptr, key)
      end

      # Every pair, converted (see `NvValue`).
      # Nesting deeper than `MAX_DEPTH` raises `Error` (a hostile or corrupt
      # nvlist cannot exhaust the stack).
      def to_h(depth : Int32 = 0) : Hash(String, NvValue)
        raise Error.new("nvlist", "nvlist nested deeper than #{MAX_DEPTH} levels") if depth > MAX_DEPTH
        result = {} of String => NvValue
        pair = LibNvpair.nvlist_next_nvpair(@ptr, LibNvpair::Nvpair.null)
        until pair.null?
          result[String.new(LibNvpair.nvpair_name(pair))] = NvList.value(pair, depth)
          pair = LibNvpair.nvlist_next_nvpair(@ptr, pair)
        end
        result
      end

      # One pair's value, whatever its type.
      def self.value(pair : LibNvpair::Nvpair, depth : Int32 = 0) : NvValue
        case LibNvpair.nvpair_type(pair)
        when LibNvpair::DATA_TYPE_BOOLEAN       then true
        when LibNvpair::DATA_TYPE_BOOLEAN_VALUE then read(0) { |ptr| LibNvpair.nvpair_value_boolean_value(pair, ptr) } != 0
        when LibNvpair::DATA_TYPE_BYTE          then read(0_u8) { |ptr| LibNvpair.nvpair_value_byte(pair, ptr) }.to_i64
        when LibNvpair::DATA_TYPE_INT8          then read(0_i8) { |ptr| LibNvpair.nvpair_value_int8(pair, ptr) }.to_i64
        when LibNvpair::DATA_TYPE_UINT8         then read(0_u8) { |ptr| LibNvpair.nvpair_value_uint8(pair, ptr) }.to_i64
        when LibNvpair::DATA_TYPE_INT16         then read(0_i16) { |ptr| LibNvpair.nvpair_value_int16(pair, ptr) }.to_i64
        when LibNvpair::DATA_TYPE_UINT16        then read(0_u16) { |ptr| LibNvpair.nvpair_value_uint16(pair, ptr) }.to_i64
        when LibNvpair::DATA_TYPE_INT32         then read(0_i32) { |ptr| LibNvpair.nvpair_value_int32(pair, ptr) }.to_i64
        when LibNvpair::DATA_TYPE_UINT32        then read(0_u32) { |ptr| LibNvpair.nvpair_value_uint32(pair, ptr) }.to_i64
        when LibNvpair::DATA_TYPE_INT64         then read(0_i64) { |ptr| LibNvpair.nvpair_value_int64(pair, ptr) }
        when LibNvpair::DATA_TYPE_HRTIME        then read(0_i64) { |ptr| LibNvpair.nvpair_value_hrtime(pair, ptr) }
        when LibNvpair::DATA_TYPE_UINT64        then read(0_u64) { |ptr| LibNvpair.nvpair_value_uint64(pair, ptr) }
        when LibNvpair::DATA_TYPE_DOUBLE        then read(0.0) { |ptr| LibNvpair.nvpair_value_double(pair, ptr) }
        when LibNvpair::DATA_TYPE_STRING
          str = read(Pointer(LibC::Char).null) { |ptr| LibNvpair.nvpair_value_string(pair, ptr) }
          str.null? ? nil : String.new(str)
        when LibNvpair::DATA_TYPE_NVLIST
          sub = read(LibNvpair::Nvlist.null) { |ptr| LibNvpair.nvpair_value_nvlist(pair, ptr) }
          NvList.new(sub, false).to_h(depth + 1).as(NvValue)
        when LibNvpair::DATA_TYPE_BOOLEAN_ARRAY
          read_array(Int32) { |ptr, count| LibNvpair.nvpair_value_boolean_array(pair, ptr, count) }.map { |v| (v != 0).as(NvValue) }
        when LibNvpair::DATA_TYPE_BYTE_ARRAY
          read_array(UInt8) { |ptr, count| LibNvpair.nvpair_value_byte_array(pair, ptr, count) }.map { |v| v.to_i64.as(NvValue) }
        when LibNvpair::DATA_TYPE_INT8_ARRAY
          read_array(Int8) { |ptr, count| LibNvpair.nvpair_value_int8_array(pair, ptr, count) }.map { |v| v.to_i64.as(NvValue) }
        when LibNvpair::DATA_TYPE_UINT8_ARRAY
          read_array(UInt8) { |ptr, count| LibNvpair.nvpair_value_uint8_array(pair, ptr, count) }.map { |v| v.to_i64.as(NvValue) }
        when LibNvpair::DATA_TYPE_INT16_ARRAY
          read_array(Int16) { |ptr, count| LibNvpair.nvpair_value_int16_array(pair, ptr, count) }.map { |v| v.to_i64.as(NvValue) }
        when LibNvpair::DATA_TYPE_UINT16_ARRAY
          read_array(UInt16) { |ptr, count| LibNvpair.nvpair_value_uint16_array(pair, ptr, count) }.map { |v| v.to_i64.as(NvValue) }
        when LibNvpair::DATA_TYPE_INT32_ARRAY
          read_array(Int32) { |ptr, count| LibNvpair.nvpair_value_int32_array(pair, ptr, count) }.map { |v| v.to_i64.as(NvValue) }
        when LibNvpair::DATA_TYPE_UINT32_ARRAY
          read_array(UInt32) { |ptr, count| LibNvpair.nvpair_value_uint32_array(pair, ptr, count) }.map { |v| v.to_i64.as(NvValue) }
        when LibNvpair::DATA_TYPE_INT64_ARRAY
          read_array(Int64) { |ptr, count| LibNvpair.nvpair_value_int64_array(pair, ptr, count) }.map(&.as(NvValue))
        when LibNvpair::DATA_TYPE_UINT64_ARRAY
          read_array(UInt64) { |ptr, count| LibNvpair.nvpair_value_uint64_array(pair, ptr, count) }.map(&.as(NvValue))
        when LibNvpair::DATA_TYPE_STRING_ARRAY
          read_array(Pointer(LibC::Char)) { |ptr, count| LibNvpair.nvpair_value_string_array(pair, ptr, count) }
            .map { |v| (v.null? ? nil : String.new(v)).as(NvValue) }
        when LibNvpair::DATA_TYPE_NVLIST_ARRAY
          read_array(LibNvpair::Nvlist) { |ptr, count| LibNvpair.nvpair_value_nvlist_array(pair, ptr, count) }
            .map { |v| NvList.new(v, false).to_h(depth + 1).as(NvValue) }
        end
      end

      private def self.read(zero : T, & : Pointer(T) ->) : T forall T
        value = zero
        yield pointerof(value)
        value
      end

      private def self.read_array(kind : T.class, & : Pointer(Pointer(T)), Pointer(UInt32) ->) : Array(T) forall T
        values = Pointer(T).null
        count = 0_u32
        yield pointerof(values), pointerof(count)
        values.null? ? [] of T : Slice.new(values, count.to_i, read_only: true).to_a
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
