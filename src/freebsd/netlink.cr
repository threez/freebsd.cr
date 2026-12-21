# A small netlink(4) client shared by the sub-libraries that talk to the
# kernel this way (`freebsd/net` uses NETLINK_ROUTE, `freebsd/pf` the
# "pfctl" generic netlink family). FreeBSD's own snl(3) helpers are
# header-only C, so this speaks the wire format directly.
require "./fiber_poll"

lib LibNetlink
  fun socket(domain : LibC::Int, type : LibC::Int, protocol : LibC::Int) : LibC::Int
  fun setsockopt(s : LibC::Int, level : LibC::Int, name : LibC::Int, value : Void*, len : UInt32) : LibC::Int
  fun send(s : LibC::Int, msg : Void*, len : LibC::SizeT, flags : LibC::Int) : LibC::SSizeT
  fun recv(s : LibC::Int, buf : Void*, len : LibC::SizeT, flags : LibC::Int) : LibC::SSizeT
end

module FreeBSD::Netlink
  AF_NETLINK = 38
  SOCK_RAW   =  3
  # OR-ed into a socket type: the descriptor is closed on exec.
  SOCK_CLOEXEC    = 0x10000000
  NETLINK_ROUTE   =          0
  NETLINK_GENERIC =         16
  SOL_NETLINK     =        270
  NETLINK_CAP_ACK =         10
  NETLINK_EXT_ACK =         11
  NLMSG_ERROR     =        0x2
  NLMSG_DONE      =        0x3
  NLM_F_REQUEST   =       0x01
  NLM_F_ACK       =       0x04
  NLM_F_REPLACE   =      0x100
  NLM_F_EXCL      =      0x200
  NLM_F_CREATE    =      0x400
  NLM_F_APPEND    =      0x800
  NLM_F_DUMP      =      0x300
  NLM_F_ACK_TLVS  =      0x200
  NLA_TYPE_MASK   =     0x3fff
  # How long a request waits for the kernel's next reply message before
  # giving up (a reply that never ends must not hang the caller).
  REPLY_TIMEOUT = 30.seconds
  # The whole request, including every message of a dump, must finish
  # within this (a kernel trickling a dump cannot hold the caller forever).
  TOTAL_TIMEOUT = 5.minutes
  private MSG_TRUNC     = 0x10 # sys/socket.h on FreeBSD (Linux uses 0x20)
  private MSG_DONTWAIT  = 0x80
  HEADER        =   16

  NLMSGERR_ATTR_MSG    = 1
  NLMSGERR_ATTR_COOKIE = 3

  GENL_ID_CTRL       = 0x10
  GENL_HEADER        =    4
  CTRL_CMD_GETFAMILY =    3
  CTRL_ATTR_ID       =    1
  CTRL_ATTR_NAME     =    2

  # A failed netlink request: the kernel's errno and, when it gave one, its
  # explanation ("unable to find interface foo").
  class Error < Exception
    getter errno : Errno
    getter kernel_message : String?

    def initialize(@errno : Errno, @kernel_message : String?, message : String)
      super(message)
    end
  end

  # A value that cannot be sent (a NUL byte inside a string attribute: the
  # kernel would read only up to it, so the checked and the used value
  # would differ). Raised before anything is sent; its errno is EINVAL, so
  # callers map it like a kernel EINVAL.
  class InvalidError < Error
    def initialize(message : String)
      super(Errno::EINVAL, nil, message)
    end
  end

  # One attribute (TLV): its type and payload.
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

  # The result of a request the kernel acknowledged: the attributes it
  # attached (`NLMSGERR_ATTR_COOKIE`), e.g. the name of a created interface.
  record Ack, cookie : Array(Attr)

  @@seq = 0_u32
  @@lock = Mutex.new
  @@family_ids = {} of String => UInt16
  @@scoped = {} of Fiber => Hash(Int32, Int32)

  # Runs the block with requests of `protocol` going through the already
  # open socket `fd` instead of a fresh one, in the current fiber only
  # (fibers spawned in the block do not inherit it). A netlink socket
  # works in the vnet it was created in, so `FreeBSD::Net.in_vnet` uses
  # this with a socket opened inside a jail. The socket is not closed.
  def self.using(protocol : Int32, fd : Int32, &)
    fiber = Fiber.current
    previous = @@lock.synchronize do
      map = (@@scoped[fiber] ||= {} of Int32 => Int32)
      old = map[protocol]?
      map[protocol] = fd
      old
    end
    begin
      yield
    ensure
      @@lock.synchronize do
        if map = @@scoped[fiber]?
          previous ? (map[protocol] = previous) : map.delete(protocol)
          @@scoped.delete(fiber) if map.empty?
        end
      end
    end
  end

  # The socket `using` installed for `protocol` in this fiber, if any.
  def self.scoped_socket(protocol : Int32) : Int32?
    @@lock.synchronize { @@scoped[Fiber.current]?.try &.[protocol]? }
  end

  def self.align(length : Int) : Int32
    ((length + 3) & ~3).to_i32
  end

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

  # Finds the first attribute of `type`.
  def self.find(attrs : Array(Attr), type : Int) : Attr?
    attrs.find { |attr| attr.type == type }
  end

  def self.attr(io : IO, type : Int, data : Bytes) : Nil
    io.write_bytes((data.size + 4).to_u16, IO::ByteFormat::SystemEndian)
    io.write_bytes(type.to_u16, IO::ByteFormat::SystemEndian)
    io.write(data)
    (align(data.size) - data.size).times { io.write_byte(0_u8) }
  end

  # A nested attribute whose content the block writes.
  def self.nested(io : IO, type : Int, & : IO ->) : Nil
    inner = IO::Memory.new
    yield inner
    attr(io, type, inner.to_slice)
  end

  # A NUL-terminated string attribute. Raises `InvalidError` for a string
  # holding a NUL byte.
  def self.attr_string(io : IO, type : Int, value : String) : Nil
    if value.includes?('\0')
      raise InvalidError.new("string attribute #{type} contains a NUL byte: #{value.inspect}")
    end
    bytes = Bytes.new(value.bytesize + 1)
    bytes.copy_from(value.to_unsafe, value.bytesize)
    attr(io, type, bytes)
  end

  def self.attr_u8(io : IO, type : Int, value : UInt8) : Nil
    attr(io, type, Bytes[value])
  end

  def self.attr_u16(io : IO, type : Int, value : UInt16) : Nil
    bytes = Bytes.new(2)
    IO::ByteFormat::SystemEndian.encode(value, bytes)
    attr(io, type, bytes)
  end

  def self.attr_u32(io : IO, type : Int, value : UInt32) : Nil
    bytes = Bytes.new(4)
    IO::ByteFormat::SystemEndian.encode(value, bytes)
    attr(io, type, bytes)
  end

  # Sends one message (`payload` follows the 16-byte header) and yields
  # every reply message (type, payload) until the kernel is done. Returns
  # the acknowledgement for requests flagged `NLM_F_ACK`; raises `Error`
  # when the kernel refuses.
  def self.transact(protocol : Int32, type : UInt16, flags : Int, payload : Bytes,
                    & : UInt16, Bytes ->) : Ack?
    {% unless flag?(:freebsd) %}
      raise Error.new(Errno::EOPNOTSUPP, nil, "netlink requires FreeBSD")
    {% end %}
    scoped = scoped_socket(protocol)
    fd = scoped || LibNetlink.socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol)
    raise Error.new(Errno.value, nil, "socket(AF_NETLINK): #{Errno.value.message}") if fd < 0
    begin
      one = 1
      {NETLINK_EXT_ACK, NETLINK_CAP_ACK}.each do |option|
        LibNetlink.setsockopt(fd, SOL_NETLINK, option, pointerof(one).as(Void*), sizeof(Int32))
      end
      seq = @@lock.synchronize { @@seq += 1 }
      message = IO::Memory.new
      message.write_bytes((HEADER + payload.size).to_u32, IO::ByteFormat::SystemEndian)
      message.write_bytes(type, IO::ByteFormat::SystemEndian)
      message.write_bytes((NLM_F_REQUEST | flags).to_u16, IO::ByteFormat::SystemEndian)
      message.write_bytes(seq, IO::ByteFormat::SystemEndian)
      message.write_bytes(0_u32, IO::ByteFormat::SystemEndian)
      message.write(payload)
      data = message.to_slice
      loop do
        break if LibNetlink.send(fd, data.to_unsafe.as(Void*), data.size, 0) >= 0
        next if Errno.value.eintr?
        raise Error.new(Errno.value, nil, "netlink send: #{Errno.value.message}")
      end
      dump = flags & NLM_F_DUMP == NLM_F_DUMP
      acked = flags & NLM_F_ACK != 0
      buffer = Bytes.new(256 * 1024)
      deadline = monotonic + TOTAL_TIMEOUT
      loop do
        raise Error.new(Errno::ETIMEDOUT, nil, "netlink: request not finished within #{TOTAL_TIMEOUT}") if monotonic > deadline
        iov = LibC::Iovec.new(iov_base: buffer.to_unsafe.as(Void*), iov_len: LibC::SizeT.new(buffer.size))
        msg = LibC::Msghdr.new
        msg.msg_iov = pointerof(iov)
        msg.msg_iovlen = 1
        # MSG_DONTWAIT makes this one read non-blocking without touching the
        # socket's flags (a scoped socket's file description is shared); when
        # nothing is there yet the fiber waits through FiberPoll so other
        # fibers keep running.
        received = LibC.recvmsg(fd, pointerof(msg), MSG_DONTWAIT).to_i64
        # A datagram larger than the buffer is cut: refuse instead of
        # returning an incomplete dump.
        if received >= 0 && msg.msg_flags & MSG_TRUNC != 0
          raise Error.new(Errno::EMSGSIZE, nil, "netlink: reply larger than #{buffer.size} bytes (truncated)")
        end
        if received < 0
          next if Errno.value.eintr?
          if Errno.value.in?(Errno::EAGAIN, Errno::EWOULDBLOCK)
            left = deadline - monotonic
            wait = left < REPLY_TIMEOUT ? left : REPLY_TIMEOUT
            if wait <= Time::Span.zero || FiberPoll.wait(fd, wait) { false }.timeout?
              raise Error.new(Errno::ETIMEDOUT, nil, "netlink recv: no reply within #{REPLY_TIMEOUT}")
            end
            next
          end
          raise Error.new(Errno.value, nil, "netlink recv: #{Errno.value.message}")
        end
        chunk = buffer[0, received]
        offset = 0
        while offset + HEADER <= chunk.size
          length = IO::ByteFormat::SystemEndian.decode(UInt32, chunk[offset, 4]).to_i
          reply_type = IO::ByteFormat::SystemEndian.decode(UInt16, chunk[offset + 4, 2])
          reply_flags = IO::ByteFormat::SystemEndian.decode(UInt16, chunk[offset + 6, 2])
          reply_seq = IO::ByteFormat::SystemEndian.decode(UInt32, chunk[offset + 8, 4])
          break if length < HEADER || offset + length > chunk.size
          body = chunk[offset + HEADER, length - HEADER]
          offset += align(length)
          next unless reply_seq == seq
          case reply_type
          when NLMSG_DONE
            return
          when NLMSG_ERROR
            return error_or_ack(body, reply_flags)
          else
            yield reply_type, body
            return unless dump || acked
          end
        end
      end
    ensure
      LibC.close(fd) unless scoped
    end
  end

  private def self.monotonic : Time::Span
    seconds, nanoseconds = Crystal::System::Time.monotonic
    Time::Span.new(seconds: seconds, nanoseconds: nanoseconds)
  end

  # NLMSG_ERROR: int error, the (capped) original header, then TLVs.
  private def self.error_or_ack(body : Bytes, flags : UInt16) : Ack
    code = IO::ByteFormat::SystemEndian.decode(Int32, body[0, 4])
    tlvs = body.size > 4 + HEADER ? parse_attrs(body[4 + HEADER..]) : [] of Attr
    if code != 0
      # FreeBSD reports the positive errno (Linux a negative one).
      errno = Errno.new(code.abs)
      text = find(tlvs, NLMSGERR_ATTR_MSG).try(&.string)
      raise Error.new(errno, text, text ? "#{errno.message} (#{text})" : errno.message)
    end
    Ack.new(find(tlvs, NLMSGERR_ATTR_COOKIE).try(&.nested) || [] of Attr)
  end

  # --- generic netlink -------------------------------------------------------

  # The id of a generic netlink family (`"pfctl"`), cached.
  def self.genl_family_id(name : String) : UInt16?
    @@lock.synchronize { @@family_ids[name]? } || begin
      body = IO::Memory.new
      attr_string(body, CTRL_ATTR_NAME, name)
      id = nil
      genl_request(GENL_ID_CTRL.to_u16, CTRL_CMD_GETFAMILY.to_u8, 0, body.to_slice) do |attrs|
        id = find(attrs, CTRL_ATTR_ID).try(&.u16)
      end
      id.try { |found| @@lock.synchronize { @@family_ids[name] = found } }
    rescue ex : Error
      raise ex unless ex.errno.enoent?
      nil
    end
  end

  # A generic netlink request (command `cmd` of `family`); yields the
  # attributes of every reply.
  def self.genl_request(family : UInt16, cmd : UInt8, flags : Int, body : Bytes, & : Array(Attr) ->) : Nil
    payload = IO::Memory.new
    payload.write_byte(cmd)
    payload.write_byte(0_u8)
    payload.write_bytes(0_u16, IO::ByteFormat::SystemEndian)
    payload.write(body)
    transact(NETLINK_GENERIC, family, flags, payload.to_slice) do |_type, reply|
      yield parse_attrs(reply[GENL_HEADER..])
    end
  end
end
