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
    private NV_TYPE_NULL   = 1
    private NV_TYPE_BOOL   = 2
    private NV_TYPE_NUMBER = 3
    private NV_TYPE_STRING = 4
    private NV_TYPE_NVLIST = 5
    private NV_TYPE_BINARY = 7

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
