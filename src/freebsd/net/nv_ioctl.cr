require "../nvlist"

lib LibNet
  # struct ifreq with ifr_cap_nv (<net/if.h>, struct ifreq_nv_req): a packed
  # nvlist buffer, used by pfsync's SIOC{S,G}ETPFSYNCNV.
  struct IfreqNv
    name : UInt8[16]
    buf_length : UInt32 # total size of the buffer
    length : UInt32     # length of the filled part
    buffer : Void*
  end
end

module FreeBSD::Net
  # :nodoc:
  # Shared plumbing of the nvlist-over-ioctl drivers (pfsync, ovpn).
  module NV
    # :nodoc:
    # Overwrites every binary payload of the nvlist (nested lists too) in
    # place. libnv does not wipe on destroy, and keys go in as binaries
    # (a copy of the caller's). Call before the builder is closed.
    def self.wipe(builder : NVList::Builder) : Nil
      {% if flag?(:freebsd) %}
        wipe_nvlist(builder.to_unsafe)
      {% end %}
    end

    {% if flag?(:freebsd) %}
      private NV_TYPE_NVLIST = 5
      private NV_TYPE_BINARY = 7

      # :nodoc:
      def self.wipe_nvlist(nvl : LibNv::Nvlist) : Nil
        cookie = Pointer(Void).null
        type = 0
        while name = LibNv.nvlist_next(nvl, pointerof(type), pointerof(cookie))
          case type
          when NV_TYPE_BINARY
            size = LibC::SizeT.new(0)
            data = LibNv.nvlist_get_binary(nvl, name, pointerof(size))
            LibNet.explicit_bzero(data, size) unless data.null?
          when NV_TYPE_NVLIST
            wipe_nvlist(LibNv.nvlist_get_nvlist(nvl, name))
          end
        end
      end
    {% end %}

    # Packs `builder` and yields the bytes; they are wiped and freed
    # afterwards (they may carry key material).
    def self.pack(op : String, builder : NVList::Builder, & : Bytes ->)
      {% if flag?(:freebsd) %}
        size = LibC::SizeT.new(0)
        packed = LibNv.nvlist_pack(builder.to_unsafe, pointerof(size))
        raise SystemError.new(op, "#{op}: nvlist_pack failed") if packed.null?
        begin
          yield Bytes.new(packed.as(UInt8*), size)
        ensure
          LibNet.explicit_bzero(packed, size)
          LibC.free(packed)
          wipe(builder)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Unpacks a kernel reply and yields it; the nvlist is destroyed after.
    def self.unpack(op : String, bytes : Bytes, & : NVList::PullParser -> T) : T forall T
      {% if flag?(:freebsd) %}
        reply = LibNv.nvlist_unpack(bytes.to_unsafe.as(Void*), LibC::SizeT.new(bytes.size), 0)
        raise SystemError.new(op, "#{op}: cannot unpack the kernel's reply") if reply.null?
        begin
          yield NVList::PullParser.new(reply)
        ensure
          LibNv.nvlist_destroy(reply)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # An nvlist number holding a port in network byte order, which is how
    # the kernel stores `sin_port` (ovpn copies it unchanged).
    def self.network_order(port : UInt16) : UInt16
      bytes = Bytes.new(2)
      IO::ByteFormat::NetworkEndian.encode(port, bytes)
      IO::ByteFormat::SystemEndian.decode(UInt16, bytes)
    end

    # The inverse of `network_order`.
    def self.host_order(port : UInt16) : UInt16
      bytes = Bytes.new(2)
      IO::ByteFormat::SystemEndian.encode(port, bytes)
      IO::ByteFormat::NetworkEndian.decode(UInt16, bytes)
    end

    # A sockaddr as the kernel wants it inside an nvlist (`sin_len`,
    # `sin_family`, port 0, the address, zero padding): 16 bytes for IPv4,
    # 28 for IPv6.
    def self.sockaddr(family : Int32, address : Bytes, scope_id : UInt32 = 0_u32) : Bytes
      if family == AF_INET6
        raise InvalidError.new("address", "an IPv6 address has 16 bytes") unless address.size == 16
        bytes = Bytes.new(28, 0_u8)
        bytes[0] = 28_u8
        bytes[1] = AF_INET6.to_u8
        address.copy_to(bytes[8, 16])
        IO::ByteFormat::SystemEndian.encode(scope_id, bytes[24, 4])
      elsif family == AF_INET
        raise InvalidError.new("address", "an IPv4 address has 4 bytes") unless address.size == 4
        bytes = Bytes.new(16, 0_u8)
        bytes[0] = 16_u8
        bytes[1] = AF_INET.to_u8
        address.copy_to(bytes[4, 4])
      else
        raise InvalidError.new("address", "unsupported address family #{family}")
      end
      bytes
    end

    # Reads the address of a `sockaddr_in` / `sockaddr_in6` (the inverse of
    # `sockaddr`); nil for other families or short buffers.
    def self.read_sockaddr(bytes : Bytes) : {IPAddress, UInt32}?
      return if bytes.size < 2
      case bytes[1].to_i
      when AF_INET
        return if bytes.size < 8
        {IPAddress.new(AF_INET, bytes[4, 4].dup, 32), 0_u32}
      when AF_INET6
        return if bytes.size < 24
        scope = bytes.size >= 28 ? IO::ByteFormat::SystemEndian.decode(UInt32, bytes[24, 4]) : 0_u32
        {IPAddress.new(AF_INET6, bytes[8, 16].dup, 128), scope}
      end
    end

    # SIOCSDRVSPEC with the driver command `command` and a packed request.
    def self.drvspec_set(op : String, name : String, command : UInt64, data : Bytes?) : Nil
      drv = LibNet::Ifdrv.new
      Net.copy_name(drv.name.to_unsafe, name)
      drv.cmd = command
      drv.len = LibC::SizeT.new(data.try(&.size) || 0)
      drv.data = data.try(&.to_unsafe.as(Void*)) || Pointer(Void).null
      Net.ioctl(op, IOC::SIOCSDRVSPEC, pointerof(drv), name)
    end

    # SIOCGDRVSPEC; the buffer grows while the driver answers ENOSPC, and
    # the reply bytes are returned.
    def self.drvspec_get(op : String, name : String, command : UInt64, initial : Int32 = 4096, limit : Int32 = 4 * 1024 * 1024) : Bytes
      size = initial
      loop do
        buffer = Bytes.new(size)
        drv = LibNet::Ifdrv.new
        Net.copy_name(drv.name.to_unsafe, name)
        drv.cmd = command
        drv.len = LibC::SizeT.new(size)
        drv.data = buffer.to_unsafe.as(Void*)
        begin
          Net.ioctl(op, IOC::SIOCGDRVSPEC, pointerof(drv), name)
          return buffer[0, drv.len.to_i].dup
        rescue ex : SystemError
          raise ex unless ex.errno == Errno::ENOSPC && size < limit
          size *= 2
        end
      end
    end
  end
end
