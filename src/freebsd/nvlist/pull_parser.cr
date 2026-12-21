module FreeBSD::NVList
  # Raised by `PullParser` when a key exists but holds a different nvlist type
  # than the one requested (e.g. a number where a string was expected).
  #
  # libnv's `nvlist_get_*` functions `abort()` the process on a type mismatch,
  # so the parser checks the type first and raises this instead — decoding
  # untrusted input (e.g. from a privsep peer) must never be able to crash the
  # receiver. Subclass of `KeyError` so existing `rescue KeyError` keeps working.
  class WrongTypeError < KeyError
  end

  # Reads keys from an nvlist received from `cap_recv_nvlist` or
  # `cap_xfer_nvlist`. Does NOT own the pointer — the caller is responsible
  # for lifetime management (the kernel owns received nvlists; do not destroy).
  #
  # Every reader checks the key's type before reading it: an absent key raises
  # `KeyError`, a key of the wrong type raises `WrongTypeError`. The optional
  # readers (`read_string?`, …) return `nil` for an absent key *or* an
  # nvlist null value (which is how `Builder#field` encodes `nil`).
  #
  # ```
  # require "freebsd/nvlist"
  #
  # pull = FreeBSD::NVList::PullParser.new(raw_nvlist_ptr)
  # name = pull.read_string("name")
  # count = pull.read_number("count")
  # ```
  class PullParser
    # nvlist value types, from <sys/nv.h>.
    private NV_TYPE_NULL         =  1
    private NV_TYPE_BOOL         =  2
    private NV_TYPE_NUMBER       =  3
    private NV_TYPE_STRING       =  4
    private NV_TYPE_NVLIST       =  5
    private NV_TYPE_BINARY       =  7
    private NV_TYPE_NUMBER_ARRAY =  9
    private NV_TYPE_STRING_ARRAY = 10
    private NV_TYPE_NVLIST_ARRAY = 11

    def initialize(@nvl : LibNv::Nvlist)
    end

    # True if the given key exists in the nvlist (with any type).
    def exists?(key : String) : Bool
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        LibNv.nvlist_exists(@nvl, key)
      {% else %}
        false
      {% end %}
    end

    # True if the key exists and holds a nested nvlist.
    def nvlist?(key : String) : Bool
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        LibNv.nvlist_exists_type(@nvl, key, NV_TYPE_NVLIST)
      {% else %}
        false
      {% end %}
    end

    # True if the key exists and holds an nvlist null value.
    def null?(key : String) : Bool
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        LibNv.nvlist_exists_type(@nvl, key, NV_TYPE_NULL)
      {% else %}
        false
      {% end %}
    end

    # Read a boolean value. Raises `KeyError` if absent, `WrongTypeError` if
    # the key holds another type.
    def read_bool(key : String) : Bool
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        check_type!(key, NV_TYPE_BOOL, "bool")
        LibNv.nvlist_get_bool(@nvl, key)
      {% else %}
        raise FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    # Read an unsigned 64-bit integer. Raises `KeyError` if absent,
    # `WrongTypeError` if the key holds another type.
    def read_number(key : String) : UInt64
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        check_type!(key, NV_TYPE_NUMBER, "number")
        LibNv.nvlist_get_number(@nvl, key)
      {% else %}
        raise FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    # Read a string. Raises `KeyError` if absent, `WrongTypeError` if the key
    # holds another type.
    def read_string(key : String) : String
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        check_type!(key, NV_TYPE_STRING, "string")
        String.new(LibNv.nvlist_get_string(@nvl, key))
      {% else %}
        raise FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    # Read a binary value (returns a copy of the bytes). Raises `KeyError` if
    # absent, `WrongTypeError` if the key holds another type.
    def read_binary(key : String) : Bytes
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        check_type!(key, NV_TYPE_BINARY, "binary")
        size = LibC::SizeT.new(0)
        ptr = LibNv.nvlist_get_binary(@nvl, key, pointerof(size))
        Bytes.new(ptr.as(UInt8*), size).dup
      {% else %}
        raise FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    # Read a nested nvlist as a new (non-owning) `PullParser`. Raises
    # `KeyError` if absent, `WrongTypeError` if the key holds another type.
    def read_nvlist(key : String) : PullParser
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        check_type!(key, NV_TYPE_NVLIST, "nvlist")
        PullParser.new(LibNv.nvlist_get_nvlist(@nvl, key))
      {% else %}
        raise FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    # Read an array of numbers. Raises `KeyError` if absent,
    # `WrongTypeError` if the key holds another type.
    def read_number_array(key : String) : Array(UInt64)
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        check_type!(key, NV_TYPE_NUMBER_ARRAY, "number array")
        count = LibC::SizeT.new(0)
        ptr = LibNv.nvlist_get_number_array(@nvl, key, pointerof(count))
        Array(UInt64).new(count) { |i| ptr[i] }
      {% else %}
        raise FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    # Read an array of strings. Raises `KeyError` if absent,
    # `WrongTypeError` if the key holds another type.
    def read_string_array(key : String) : Array(String)
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        check_type!(key, NV_TYPE_STRING_ARRAY, "string array")
        count = LibC::SizeT.new(0)
        ptr = LibNv.nvlist_get_string_array(@nvl, key, pointerof(count))
        Array(String).new(count) { |i| String.new(ptr[i]) }
      {% else %}
        raise FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    # Read an array of nested nvlists as (non-owning) `PullParser`s.
    def read_nvlist_array(key : String) : Array(PullParser)
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        check_type!(key, NV_TYPE_NVLIST_ARRAY, "nvlist array")
        count = LibC::SizeT.new(0)
        ptr = LibNv.nvlist_get_nvlist_array(@nvl, key, pointerof(count))
        Array(PullParser).new(count) { |i| PullParser.new(ptr[i]) }
      {% else %}
        raise FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    def read_number_array?(key : String) : Array(UInt64)?
      absent_or_null?(key) ? nil : read_number_array(key)
    end

    def read_string_array?(key : String) : Array(String)?
      absent_or_null?(key) ? nil : read_string_array(key)
    end

    def read_nvlist_array?(key : String) : Array(PullParser)?
      absent_or_null?(key) ? nil : read_nvlist_array(key)
    end

    # Yields each key with its libnv type number (`NV_TYPE_*` from
    # `<sys/nv.h>`), in insertion order.
    def each_key(& : String, Int32 ->) : Nil
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        cookie = Pointer(Void).null
        type = 0
        loop do
          name = LibNv.nvlist_next(@nvl, pointerof(type), pointerof(cookie))
          break if name.null?
          yield String.new(name), type
        end
      {% else %}
        raise FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    # All keys, in insertion order.
    def keys : Array(String)
      list = [] of String
      each_key { |name, _| list << name }
      list
    end

    # A value of a generic nvlist, as returned by `#to_h`.
    alias Value = (Bool | UInt64 | String | Bytes | Array(UInt64) |
                   Array(String) | Hash(String, Value) |
                   Array(Hash(String, Value)))?

    # Decodes the whole nvlist into plain Crystal values (nested nvlists
    # become hashes). Descriptors and bool arrays are omitted.
    def to_h : Hash(String, Value)
      hash = {} of String => Value
      each_key do |name, type|
        case type
        when NV_TYPE_NULL         then hash[name] = nil
        when NV_TYPE_BOOL         then hash[name] = read_bool(name)
        when NV_TYPE_NUMBER       then hash[name] = read_number(name)
        when NV_TYPE_STRING       then hash[name] = read_string(name)
        when NV_TYPE_NVLIST       then hash[name] = read_nvlist(name).to_h
        when NV_TYPE_BINARY       then hash[name] = read_binary(name)
        when NV_TYPE_NUMBER_ARRAY then hash[name] = read_number_array(name)
        when NV_TYPE_STRING_ARRAY then hash[name] = read_string_array(name)
        when NV_TYPE_NVLIST_ARRAY then hash[name] = read_nvlist_array(name).map(&.to_h)
        end
      end
      hash
    end

    # Optional readers — return nil if the key is absent or holds a null
    # value. A present key of another type still raises `WrongTypeError`.
    def read_bool?(key : String) : Bool?
      absent_or_null?(key) ? nil : read_bool(key)
    end

    def read_number?(key : String) : UInt64?
      absent_or_null?(key) ? nil : read_number(key)
    end

    def read_string?(key : String) : String?
      absent_or_null?(key) ? nil : read_string(key)
    end

    def read_binary?(key : String) : Bytes?
      absent_or_null?(key) ? nil : read_binary(key)
    end

    def read_nvlist?(key : String) : PullParser?
      absent_or_null?(key) ? nil : read_nvlist(key)
    end

    # Returns the raw pointer. Useful for passing to C functions.
    def to_unsafe : LibNv::Nvlist
      @nvl
    end

    private def absent_or_null?(key : String) : Bool
      !exists?(key) || null?(key)
    end

    private def check_type!(key : String, type : Int32, name : String) : Nil
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        return if LibNv.nvlist_exists_type(@nvl, key, type)
        raise KeyError.new("nvlist key not found: #{key}") unless exists?(key)
        raise WrongTypeError.new("nvlist key #{key} is not a #{name}")
      {% end %}
    end
  end
end
