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
