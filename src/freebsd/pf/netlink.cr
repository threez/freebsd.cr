lib LibPF
  fun socket(domain : LibC::Int, type : LibC::Int, protocol : LibC::Int) : LibC::Int
  fun send(s : LibC::Int, msg : Void*, len : LibC::SizeT, flags : LibC::Int) : LibC::SSizeT
  fun recv(s : LibC::Int, buf : Void*, len : LibC::SizeT, flags : LibC::Int) : LibC::SSizeT
end

module FreeBSD::PF
  # :nodoc:
  # A minimal generic netlink client (FreeBSD netlink(4)), for the parts of
  # pf that 15.1 only exposes through its "pfctl" netlink family.
  module Netlink
    AF_NETLINK         =     38
    SOCK_RAW           =      3
    NETLINK_GENERIC    =     16
    NLMSG_ERROR        =    0x2
    NLMSG_DONE         =    0x3
    NLM_F_REQUEST      =   0x01
    NLM_F_DUMP         =  0x300
    GENL_ID_CTRL       =   0x10
    CTRL_CMD_GETFAMILY =      3
    CTRL_ATTR_ID       =      1
    CTRL_ATTR_NAME     =      2
    NLA_TYPE_MASK      = 0x3fff
    HEADER             =     16
    GENL_HEADER        =      4

    # pf's netlink family (netpfil/pf/pf_nl.h)
    PFNL_CMD_GETSTATES =  1_u8
    PFNL_CMD_GET_ADDRS = 21_u8
    PFNL_CMD_GET_ADDR  = 22_u8
    PF_AA_TICKET       =     2
    PF_AA_NR           =     3
    PF_AA_R_NUM        =     4
    PF_AA_R_ACTION     =     5
    PF_AA_AF           =     7
    PF_AA_ANCHOR       =     8
    PF_AA_ADDR         =     9
    PF_AA_WHICH        =    10
    PF_PA_ADDR         =     1
    PF_PA_IFNAME       =     2
    PF_AT_ADDR         =     1
    PF_AT_MASK         =     2
    PF_AT_IFNAME       =     3
    PF_AT_TABLENAME    =     4
    PF_AT_TYPE         =     5
    PF_AT_IFLAGS       =     6

    # One attribute: its type and payload.
    record Attr, type : UInt16, data : Bytes do
      def u8 : UInt8
        data[0]
      end

      def u16 : UInt16
        IO::ByteFormat::SystemEndian.decode(UInt16, data[0, 2])
      end

      def u32 : UInt32
        IO::ByteFormat::SystemEndian.decode(UInt32, data[0, 4])
      end

      def u64 : UInt64
        IO::ByteFormat::SystemEndian.decode(UInt64, data[0, 8])
      end

      def string : String
        length = data.index(0_u8) || data.size
        String.new(data[0, length])
      end

      def nested : Array(Attr)
        Netlink.parse_attrs(data)
      end
    end

    @@family_ids = {} of String => UInt16
    @@seq = 0_u32
    @@lock = Mutex.new

    def self.parse_attrs(bytes : Bytes) : Array(Attr)
      attrs = [] of Attr
      offset = 0
      while offset + 4 <= bytes.size
        length = IO::ByteFormat::SystemEndian.decode(UInt16, bytes[offset, 2]).to_i
        type = IO::ByteFormat::SystemEndian.decode(UInt16, bytes[offset + 2, 2]) & NLA_TYPE_MASK
        break if length < 4 || offset + length > bytes.size
        attrs << Attr.new(type, bytes[offset + 4, length - 4])
        offset += align(length)
      end
      attrs
    end

    def self.align(length : Int) : Int32
      ((length + 3) & ~3).to_i32
    end

    # Writes one attribute.
    def self.attr(io : IO, type : Int, data : Bytes) : Nil
      io.write_bytes((data.size + 4).to_u16, IO::ByteFormat::SystemEndian)
      io.write_bytes(type.to_u16, IO::ByteFormat::SystemEndian)
      io.write(data)
      (align(data.size) - data.size).times { io.write_byte(0_u8) }
    end

    def self.attr_string(io : IO, type : Int, value : String) : Nil
      bytes = Bytes.new(value.bytesize + 1)
      bytes.copy_from(value.to_unsafe, value.bytesize)
      attr(io, type, bytes)
    end

    def self.attr_u8(io : IO, type : Int, value : UInt8) : Nil
      attr(io, type, Bytes[value])
    end

    def self.attr_u32(io : IO, type : Int, value : UInt32) : Nil
      bytes = Bytes.new(4)
      IO::ByteFormat::SystemEndian.encode(value, bytes)
      attr(io, type, bytes)
    end

    def self.attr_u16(io : IO, type : Int, value : UInt16) : Nil
      bytes = Bytes.new(2)
      IO::ByteFormat::SystemEndian.encode(value, bytes)
      attr(io, type, bytes)
    end

    # The id of a generic netlink family (`"pfctl"`).
    def self.family_id(name : String) : UInt16
      @@lock.synchronize { @@family_ids[name]? } || begin
        body = IO::Memory.new
        attr_string(body, CTRL_ATTR_NAME, name)
        id = nil
        request(GENL_ID_CTRL.to_u16, CTRL_CMD_GETFAMILY.to_u8, 0, body.to_slice) do |attrs|
          attrs.each { |a| id = a.u16 if a.type == CTRL_ATTR_ID }
        end
        found = id || raise SystemError.new("netlink", "netlink family #{name.inspect} not found (is pf.ko loaded?)")
        @@lock.synchronize { @@family_ids[name] = found }
        found
      end
    end

    # Sends one request and yields the attributes of every reply message
    # until the kernel says done (or acknowledges the request).
    def self.request(family : UInt16, cmd : UInt8, flags : Int, body : Bytes, & : Array(Attr) ->) : Nil
      {% unless flag?(:freebsd) %}
        raise UnsupportedPlatformError.new
      {% end %}
      fd = LibPF.socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC)
      raise Error.from_errno("socket(AF_NETLINK)") if fd < 0
      begin
        seq = @@lock.synchronize { @@seq += 1 }
        message = IO::Memory.new
        message.write_bytes((HEADER + GENL_HEADER + body.size).to_u32, IO::ByteFormat::SystemEndian)
        message.write_bytes(family, IO::ByteFormat::SystemEndian)
        message.write_bytes((NLM_F_REQUEST | flags).to_u16, IO::ByteFormat::SystemEndian)
        message.write_bytes(seq, IO::ByteFormat::SystemEndian)
        message.write_bytes(0_u32, IO::ByteFormat::SystemEndian)
        message.write_byte(cmd)
        message.write_byte(0_u8)
        message.write_bytes(0_u16, IO::ByteFormat::SystemEndian)
        message.write(body)
        data = message.to_slice
        loop do
          sent = LibPF.send(fd, data.to_unsafe.as(Void*), data.size, 0)
          break if sent >= 0
          next if Errno.value.eintr?
          raise Error.from_errno("netlink send")
        end
        buffer = Bytes.new(256 * 1024)
        loop do
          received = LibPF.recv(fd, buffer.to_unsafe.as(Void*), buffer.size, 0)
          if received < 0
            next if Errno.value.eintr?
            raise Error.from_errno("netlink recv")
          end
          chunk = buffer[0, received]
          offset = 0
          while offset + HEADER <= chunk.size
            length = IO::ByteFormat::SystemEndian.decode(UInt32, chunk[offset, 4]).to_i
            type = IO::ByteFormat::SystemEndian.decode(UInt16, chunk[offset + 4, 2])
            reply_seq = IO::ByteFormat::SystemEndian.decode(UInt32, chunk[offset + 8, 4])
            break if length < HEADER || offset + length > chunk.size
            payload = chunk[offset + HEADER, length - HEADER]
            offset += align(length)
            next unless reply_seq == seq
            case type
            when NLMSG_DONE
              return
            when NLMSG_ERROR
              code = IO::ByteFormat::SystemEndian.decode(Int32, payload[0, 4])
              return if code == 0
              raise Error.from_errno("netlink", Errno.new(-code))
            else
              yield parse_attrs(payload[GENL_HEADER..])
              return if flags & NLM_F_DUMP == 0
            end
          end
        end
      ensure
        LibC.close(fd)
      end
    end
  end
end
