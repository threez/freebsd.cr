require "../nvlist"
require "./errors"

module FreeBSD::Privsep
  # nvlist payload codec for privsep frames.
  #
  # Unlike `Casper::Codec::NVList` this treats every decoding problem as a
  # `ProtocolError` (an unpackable buffer, a missing key, a wrong type, a
  # number out of range for the field), because the bytes come from a peer
  # that may be compromised. Combined with the type-checked
  # `NVList::PullParser`, no payload can crash the receiver — at worst it
  # trips a trap.
  module Codec
    # Most elements one `Array`/`Hash` argument may hold. (A message is also
    # bounded by `Limits#max_frame`, so a count can never allocate more than
    # the message contained; this is the second bound.)
    MAX_ITEMS = 65536

    # Add `value` to `builder` under `key`. Supports `Nil`, `Bool`, all
    # integer sizes (signed ones as two's complement in the 64-bit number),
    # `Float64` (its IEEE bits as a number: libnv has no floating point),
    # `String`, `Bytes`, enums (by member **name**, a string, so a wire
    # contract survives reordering), `Time` (nested `sec`/`nsec`),
    # `Array(T)` and `Tuple` (nested list keyed "0", "1", ...), `Hash(String, T)`,
    # records with `Fields`/`NVList::Serializable`, and nilable versions
    # (`nil` is an nvlist null).
    def self.write(builder : ::FreeBSD::NVList::Builder, key : String, value) : Nil
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        case value
        when Nil                           then builder.null(key)
        when Bool                          then builder.bool(key, value)
        when Int8, Int16, Int32, Int64     then builder.number(key, value.to_i64.unsafe_as(UInt64))
        when UInt8, UInt16, UInt32, UInt64 then builder.number(key, value.to_u64)
        when Float64                       then builder.number(key, value.unsafe_as(UInt64))
        when String                        then builder.string(key, value)
        when Bytes
          # libnv cannot hold a zero-length binary: an empty one is an empty nvlist.
          value.empty? ? builder.nvlist(key) { } : builder.binary(key, value)
        when Enum then builder.string(key, value.to_s)
        when Time
          builder.nvlist(key) do |child|
            child.number("sec", value.to_utc.to_unix.unsafe_as(UInt64))
            child.number("nsec", value.nanosecond.to_u64)
          end
        when Array, Tuple
          raise ArgumentError.new("#{key}: more than #{MAX_ITEMS} elements") if value.size > MAX_ITEMS
          builder.nvlist(key) do |child|
            value.each_with_index { |item, i| write(child, i.to_s, item) }
          end
        when Hash
          raise ArgumentError.new("#{key}: more than #{MAX_ITEMS} entries") if value.size > MAX_ITEMS
          builder.nvlist(key) do |child|
            value.each { |k, v| write(child, k.to_s, v) }
          end
        else
          value.to_nvlist(builder, key)
        end
      {% end %}
    end

    # Read `key` as a `T` (see `write`). Every problem (absent key, wrong
    # type, number out of range, unknown enum name, too many elements) raises
    # `KeyError`, `OverflowError` or `ArgumentError`, which `decode` turns into a
    # `ProtocolError`. Types are checked before libnv's `get` is called.
    def self.read(pull : ::FreeBSD::NVList::PullParser, key : String, type : T.class) : T forall T
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        {% if T.nilable? && T != Nil %}
          if !pull.exists?(key) || pull.null?(key)
            nil
          else
            read(pull, key, {{ T.union_types.reject { |member| member == Nil }.first }})
          end
        {% elsif T == Nil %}
          raise KeyError.new("nvlist key #{key} is not null") unless pull.null?(key)
          nil
        {% elsif T <= Bool %}
          pull.read_bool(key)
        {% elsif T <= Int8 || T <= Int16 || T <= Int32 || T <= Int64 %}
          {{ T }}.new(pull.read_number(key).unsafe_as(Int64))
        {% elsif T <= UInt8 || T <= UInt16 || T <= UInt32 || T <= UInt64 %}
          {{ T }}.new(pull.read_number(key))
        {% elsif T <= Float64 %}
          pull.read_number(key).unsafe_as(Float64)
        {% elsif T <= String %}
          pull.read_string(key)
        {% elsif T <= Bytes %}
          pull.nvlist?(key) && pull.read_nvlist(key).keys.empty? ? Bytes.empty : pull.read_binary(key)
        {% elsif T <= Enum %}
          name = pull.read_string(key)
          {{ T }}.values.each { |member| return member if member.to_s == name }
          raise ArgumentError.new("#{key}: unknown {{ T }} #{name.inspect}")
        {% elsif T <= Time %}
          nested = pull.read_nvlist(key)
          sec = nested.read_number("sec").unsafe_as(Int64)
          nsec = nested.read_number("nsec")
          raise ArgumentError.new("#{key}: nsec out of range") if nsec > 999_999_999
          Time.unix(sec) + nsec.to_i.nanoseconds
        {% elsif T.name.starts_with?("Array(") %}
          nested = pull.read_nvlist(key)
          items = nested.keys
          raise ArgumentError.new("#{key}: more than #{MAX_ITEMS} elements") if items.size > MAX_ITEMS
          result = {{ T }}.new(items.size)
          items.size.times { |i| result << read(nested, i.to_s, {{ T.type_vars.first }}) }
          result
        {% elsif T.name.starts_with?("Tuple(") %}
          nested = pull.read_nvlist(key)
          raise ArgumentError.new("#{key}: expected {{ T.type_vars.size }} elements") if nested.keys.size != {{ T.type_vars.size }}
          {
            {% for member, i in T.type_vars %}read(nested, {{ i.stringify }}, {{ member }}),{% end %}
          }
        {% elsif T.name.starts_with?("Hash(") %}
          nested = pull.read_nvlist(key)
          names = nested.keys
          raise ArgumentError.new("#{key}: more than #{MAX_ITEMS} entries") if names.size > MAX_ITEMS
          result = {{ T }}.new
          names.each { |n| result[n] = read(nested, n, {{ T.type_vars.last }}) }
          result
        {% else %}
          {{ T }}.new(pull.read_nvlist(key))
        {% end %}
      {% else %}
        raise ::FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    # Encode a value that includes `NVList::Serializable` (or otherwise
    # implements `#to_nvlist_fields(builder)`).
    def self.encode(value) : Bytes
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        builder = ::FreeBSD::NVList::Builder.new
        begin
          value.to_nvlist_fields(builder)
          if (err = LibNv.nvlist_error(builder.to_unsafe)) != 0
            raise Error.new("nvlist encode failed: #{Errno.new(err)}")
          end
          size = LibC::SizeT.new(0)
          ptr = LibNv.nvlist_pack(builder.to_unsafe, pointerof(size))
          raise Error.new("nvlist_pack failed") if ptr.null?
          buf = Bytes.new(ptr.as(UInt8*), size).dup
          LibPrivsep.explicit_bzero(ptr.as(Void*), size) # the pack buffer may hold a secret
          LibC.free(ptr)
          buf
        ensure
          builder.close
        end
      {% else %}
        raise ::FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end

    # Decode `bytes` into `T`. Raises `ProtocolError` on any failure.
    def self.decode(bytes : Bytes, type : T.class) : T forall T
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        nvl = LibNv.nvlist_unpack(bytes.to_unsafe, bytes.size, 0)
        raise ProtocolError.new("undecodable payload for #{T}") if nvl.null?
        begin
          T.new(::FreeBSD::NVList::PullParser.new(nvl))
        rescue ex : KeyError | OverflowError | ArgumentError
          raise ProtocolError.new("bad payload for #{T}: #{ex.message}")
        ensure
          LibNv.nvlist_destroy(nvl)
        end
      {% else %}
        raise ::FreeBSD::NVList::UnsupportedPlatformError.new
      {% end %}
    end
  end
end
