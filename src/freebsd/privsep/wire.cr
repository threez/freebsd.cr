require "socket"
require "../nvlist"
require "./lib_privsep"
require "./errors"

module FreeBSD::Privsep
  # Kind of a message on the wire (the `_kind` key).
  enum FrameKind : UInt8
    # Handshake: first message each side sends (process name + served API id).
    Hello = 1
    # Request: `op` is the rpc name, `id` the caller-chosen request id.
    Call = 2
    # Successful response to the `Call` with the same `id`.
    Reply = 3
    # Failed response to the `Call` with the same `id`.
    Error = 4
    # One-way notification from the serving side; `op` is the event name.
    Event = 5
    # Supervisor control message (trap reports, shutdown) on main↔child edges.
    Control = 6

    # The value of the `_kind` key: the lower-case name (`"call"`, `"reply"`, …).
    def wire_name : String
      to_s.downcase
    end

    # :nodoc:
    def self.from_wire?(name : String) : FrameKind?
      case name
      when "hello"   then Hello
      when "call"    then Call
      when "reply"   then Reply
      when "error"   then Error
      when "event"   then Event
      when "control" then Control
      end
    end
  end

  # The handshake message: who the sender is and which API it serves.
  record Hello, process : String, serves : UInt64, wire : UInt32

  # A decoded message. Owns `fds` until they are taken (see `#take_fds`) or
  # closed (`#close_fds`).
  #
  # `payload` is the whole received nvlist (packed, libnv format) with the
  # descriptors turned into numbers: decode it with `Codec.decode`, which
  # ignores the reserved `_…` keys. `fd_names` are the keys the descriptors
  # arrived under, in the order of `fds`.
  struct Frame
    getter kind : FrameKind
    getter id : UInt32
    getter op : String
    getter payload : Bytes
    getter fds : Array(Int32)
    getter fd_names : Array(String)
    getter hello : Hello?

    def initialize(@kind, @id, @op, @payload, @fds = [] of Int32,
                   @fd_names = [] of String, @hello = nil)
    end

    # Close every descriptor that came with this frame.
    def close_fds : Nil
      @fds.each { |handle| LibC.close(handle) }
      @fds.clear
    end
  end

  # Message transport over one Unix socket: libnv nvlists with descriptors.
  #
  # **The wire format is libnv's own** (see `nvlist_send(3)`): every message
  # is one packed nvlist, with libnv's header (`0x6c`, version, flags, number
  # of descriptors, size), followed — only when the nvlist carries
  # descriptors — by one more 1-byte message with the descriptors in an
  # `SCM_RIGHTS` control message. A C program can therefore talk to a service
  # with `nvlist_xfer(3)`/`nvlist_send(3)`/`nvlist_recv(3)` on a
  # `SOCK_SEQPACKET` or `SOCK_STREAM` Unix socket.
  #
  # The frame header of earlier versions is now ordinary keys of the nvlist,
  # in the reserved `_` namespace (top level only; the call arguments use
  # their own keys and may not start with an underscore):
  #
  # | key | type | in | meaning |
  # | --- | --- | --- | --- |
  # | `_kind` | string | all | `hello`, `call`, `reply`, `error`, `event`, `control` |
  # | `_id` | number | call, reply, error | request id (non-zero, 32 bit) |
  # | `_op` | string | call, event, control | rpc / event name |
  # | `_process` | string | hello | sender's process name |
  # | `_api` | number | hello | 64-bit id of the API served (0: none) |
  # | `_wire` | number | hello | wire version (`Wire::VERSION`) |
  #
  # Descriptors are nvlist descriptors (type 6) at the top level, under the
  # name of the argument (`value` for a returned descriptor). They are taken
  # in order, so a service reads them in the order its rpc declares them.
  #
  # **Receiving is bounded.** `nvlist_recv` allocates what the header says;
  # this does not. The receive buffer is allocated once, from `max_frame`
  # (never from a field of the peer). The 19-byte libnv header is read first
  # and checked against the limits — size within `max_frame`, descriptors
  # within `max_fds`, magic, version, flags, byte order — before one more
  # byte is read; exactly `size` bytes and the announced descriptors are then
  # read and nothing beyond (messages can follow each other on a stream).
  # The packed nvlist is unpacked (and thus validated: types, bounds,
  # duplicate keys) by libnv; `_` keys are checked against the table above.
  # Anything that does not add up raises `ProtocolError`, and every
  # descriptor received with the bad message is closed first.
  #
  # `max_frame` bounds the whole message: libnv header, reserved keys,
  # arguments.
  #
  # **Record boundaries.** libnv does not set `MSG_EOR`, so the header (not
  # the record) delimits a message. This side does set it on `SOCK_SEQPACKET`
  # and treats an early end of record as a violation. FreeBSD accepts a
  # non-blocking `sendmsg` whose record does not fit the peer's buffer only
  # *partially*, so the sender loops until the whole message is out while
  # holding the write lock (messages never interleave).
  #
  # All I/O is non-blocking through Crystal's event loop, so many fibers can
  # share one `Wire` (sends are serialized; receive from a single fiber).
  class Wire
    # Size of libnv's `struct nvlist_header`.
    HEADER_SIZE = 19
    # Wire version, exchanged as `_wire` in HELLO.
    VERSION = 2_u8
    # Most descriptors in one `SCM_RIGHTS` message when sending.
    MAX_FDS_PER_MESSAGE = 32

    # Longest rpc/event name and process name accepted.
    MAX_NAME = 64

    private FORMAT = IO::ByteFormat::LittleEndian

    # libnv constants (<sys/nv_namespace.h>, nvlist.c / bsd_nvpair.c).
    private NVLIST_MAGIC       = 0x6c_u8
    private NVLIST_VERSION     =    0_u8
    private NV_FLAG_BIG_ENDIAN = 0x80_u8
    private PAIR_HEADER        =      19
    private NV_NAME_MAX        =    2048

    private T_NULL         =   1_u8
    private T_BOOL         =   2_u8
    private T_NUMBER       =   3_u8
    private T_STRING       =   4_u8
    private T_NVLIST       =   5_u8
    private T_DESCRIPTOR   =   6_u8
    private T_BINARY       =   7_u8
    private T_BOOL_ARRAY   =   8_u8
    private T_NUMBER_ARRAY =   9_u8
    private T_STRING_ARRAY =  10_u8
    private T_NVLIST_ARRAY =  11_u8
    private T_DESC_ARRAY   =  12_u8
    private T_ARRAY_NEXT   = 254_u8
    private T_NVLIST_UP    = 255_u8

    # Byte offset of the fd array inside a cmsg, i.e. `CMSG_DATA - cmsg`.
    private CMSG_ALIGN = sizeof(LibC::SizeT)
    private CMSG_DATA  = align(12)

    # :nodoc:
    def self.align(n : Int32) : Int32
      (n + CMSG_ALIGN - 1) & ~(CMSG_ALIGN - 1)
    end

    # :nodoc:
    def self.cmsg_space(bytes : Int32) : Int32
      CMSG_DATA + align(bytes)
    end

    getter socket : Socket
    getter max_frame : Int32
    getter max_fds : Int32

    @rbuf : Bytes
    @cbuf : Bytes
    @fdbyte = Bytes.new(1)
    @seqpacket : Bool
    @wmutex = Mutex.new

    def initialize(@socket : Socket, @max_frame : Int32 = 1 << 20, @max_fds : Int32 = 4)
      raise ArgumentError.new("max_frame must be at least #{HEADER_SIZE}") if @max_frame < HEADER_SIZE
      @seqpacket = @socket.type.seqpacket?
      # Sized from the limit, never from the peer.
      @rbuf = Bytes.new(@max_frame)
      # Room for max_fds descriptors; with less room the kernel sets
      # MSG_CTRUNC (and disposes of the extra rights), which we trap on.
      @cbuf = Bytes.new(Wire.cmsg_space(sizeof(Int32) * {@max_fds, 1}.max))
      @socket.read_timeout = nil
      @socket.write_timeout = nil
      tune_buffers
    end

    # Send one message. `fds` are borrowed: the caller still owns and closes
    # them (the kernel duplicates them into the peer on success). `payload`
    # is a packed nvlist holding the arguments (see `Codec.encode`), or empty.
    # `fd_names` name the descriptors (default `fd0`, `fd1`, …).
    def send(kind : FrameKind, id : UInt32, op : String, payload : Bytes = Bytes.empty,
             fds : Array(Int32) = [] of Int32, fd_names : Array(String)? = nil) : Nil
      raise Error.new("message carries #{fds.size} fds, max_fds is #{@max_fds}") if fds.size > @max_fds
      msg = Wire.build_message(kind, id, op, payload, fds.size, fd_names, nil)
      transmit(msg, fds)
    end

    # Send the handshake message.
    def send_hello(process : String, serves : UInt64) : Nil
      msg = Wire.build_message(FrameKind::Hello, 0_u32, "", Bytes.empty, 0, nil, Hello.new(process, serves, VERSION.to_u32))
      transmit(msg, [] of Int32)
    end

    private def transmit(msg : Bytes, fds : Array(Int32)) : Nil
      if msg.size > @max_frame
        raise FrameTooLargeError.new("message of #{msg.size} bytes exceeds max_frame #{@max_frame}")
      end
      @wmutex.synchronize do
        send_bytes(msg, Bytes.empty)
        fds.each_slice(MAX_FDS_PER_MESSAGE) { |slice| send_bytes(Bytes.new(1), Wire.control_for(slice)) }
      end
    ensure
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        LibPrivsep.explicit_bzero(msg.to_unsafe.as(Void*), msg.size) if msg
      {% end %}
    end

    # :nodoc:
    # Assemble one message: libnv header, the reserved keys, the descriptor
    # pairs, then the pairs of `payload` (the reserved keys and descriptors
    # come first so that the nested-nvlist headers inside `payload`, which
    # carry the number of bytes left in the buffer, stay correct).
    # ameba:disable Metrics/CyclomaticComplexity
    def self.build_message(kind : FrameKind, id : UInt32, op : String, payload : Bytes,
                           nfds : Int32, fd_names : Array(String)?, hello : Hello?) : Bytes
      body = args_body(payload)
      names = Array(String).new(nfds) { |i| fd_names.try(&.[i]?) || "fd#{i}" }
      names.each do |name|
        raise Error.new("invalid descriptor name #{name.inspect}") if name.empty? || name.starts_with?('_') || name.bytesize >= NV_NAME_MAX || name.byte_index(0_u8)
      end

      size = HEADER_SIZE + body.size + pair_size("_kind", kind.wire_name.bytesize + 1)
      case kind
      when .hello?
        h = hello || raise(Error.new("hello data missing"))
        raise Error.new("process name #{h.process.inspect} is not a valid name") unless valid_name?(h.process)
        size += pair_size("_process", h.process.bytesize + 1) + pair_size("_api", 8) + pair_size("_wire", 8)
      when .call?
        raise Error.new("operation name #{op.inspect} is not a valid name") unless valid_name?(op)
        raise Error.new("request id 0 is reserved") if id == 0
        size += pair_size("_id", 8) + pair_size("_op", op.bytesize + 1)
      when .reply?, .error?
        raise Error.new("request id 0 is reserved") if id == 0
        size += pair_size("_id", 8)
      else
        raise Error.new("operation name #{op.inspect} is not a valid name") unless valid_name?(op)
        size += pair_size("_op", op.bytesize + 1)
      end
      names.each { |name| size += pair_size(name, 8) }

      buf = Bytes.new(size)
      buf[0] = NVLIST_MAGIC
      buf[1] = NVLIST_VERSION
      buf[2] = 0_u8
      FORMAT.encode(nfds.to_u64, buf[3, 8])
      FORMAT.encode((size - HEADER_SIZE).to_u64, buf[11, 8])

      pos = HEADER_SIZE
      pos = put_string(buf, pos, "_kind", kind.wire_name)
      case kind
      when .hello?
        h = hello || raise(Error.new("hello data missing"))
        pos = put_string(buf, pos, "_process", h.process)
        pos = put_number(buf, pos, "_api", h.serves)
        pos = put_number(buf, pos, "_wire", h.wire.to_u64)
      when .call?
        pos = put_number(buf, pos, "_id", id.to_u64)
        pos = put_string(buf, pos, "_op", op)
      when .reply?, .error?
        pos = put_number(buf, pos, "_id", id.to_u64)
      else
        pos = put_string(buf, pos, "_op", op)
      end
      names.each_with_index do |name, index|
        pos = put_pair(buf, pos, T_DESCRIPTOR, name, 8_u64)
        FORMAT.encode(index.to_i64, buf[pos, 8])
        pos += 8
      end
      body.copy_to(buf[pos, body.size]) unless body.empty?
      buf
    end

    # The pairs of a packed nvlist (without libnv's header), checked to be a
    # plain nvlist: right magic, version, flags and size, no descriptors.
    private def self.args_body(payload : Bytes) : Bytes
      return Bytes.empty if payload.empty?
      unless payload.size >= HEADER_SIZE && payload[0] == NVLIST_MAGIC && payload[1] == NVLIST_VERSION &&
             payload[2] == 0_u8 && FORMAT.decode(UInt64, payload[3, 8]) == 0_u64 &&
             FORMAT.decode(UInt64, payload[11, 8]) == (payload.size - HEADER_SIZE).to_u64
        raise Error.new("payload is not a packed nvlist without descriptors (#{payload.size} bytes)")
      end
      payload[HEADER_SIZE, payload.size - HEADER_SIZE]
    end

    # :nodoc:
    def self.valid_name?(name : String) : Bool
      return false if name.empty? || name.bytesize > MAX_NAME
      name.each_byte do |byte|
        return false unless byte == '_'.ord || (byte >= '0'.ord && byte <= '9'.ord) ||
                            (byte >= 'a'.ord && byte <= 'z'.ord) || (byte >= 'A'.ord && byte <= 'Z'.ord) ||
                            byte == '.'.ord || byte == '-'.ord
      end
      true
    end

    private def self.pair_size(name : String, data : Int) : Int32
      PAIR_HEADER + name.bytesize + 1 + data
    end

    # Write a pair header + name at `pos`; returns the position of the data.
    private def self.put_pair(buf : Bytes, pos : Int32, type : UInt8, name : String, datasize : UInt64) : Int32
      buf[pos] = type
      FORMAT.encode((name.bytesize + 1).to_u16, buf[pos + 1, 2])
      FORMAT.encode(datasize, buf[pos + 3, 8])
      FORMAT.encode(0_u64, buf[pos + 11, 8])
      pos += PAIR_HEADER
      name.to_slice.copy_to(buf[pos, name.bytesize])
      buf[pos + name.bytesize] = 0_u8
      pos + name.bytesize + 1
    end

    private def self.put_string(buf : Bytes, pos : Int32, name : String, value : String) : Int32
      pos = put_pair(buf, pos, T_STRING, name, (value.bytesize + 1).to_u64)
      value.to_slice.copy_to(buf[pos, value.bytesize])
      buf[pos + value.bytesize] = 0_u8
      pos + value.bytesize + 1
    end

    private def self.put_number(buf : Bytes, pos : Int32, name : String, value : UInt64) : Int32
      pos = put_pair(buf, pos, T_NUMBER, name, 8_u64)
      FORMAT.encode(value, buf[pos, 8])
      pos + 8
    end

    # :nodoc:
    # An SCM_RIGHTS control message for `fds`.
    def self.control_for(fds : Array(Int32)) : Bytes
      ctl = Bytes.new(cmsg_space(sizeof(Int32) * fds.size))
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        hdr = ctl.to_unsafe.as(LibC::Cmsghdr*)
        hdr.value.cmsg_len = (CMSG_DATA + sizeof(Int32) * fds.size).to_u32
        hdr.value.cmsg_level = LibC::SOL_SOCKET
        hdr.value.cmsg_type = LibPrivsep::SCM_RIGHTS
        (ctl.to_unsafe + CMSG_DATA).as(Int32*).copy_from(fds.to_unsafe, fds.size)
      {% end %}
      ctl
    end

    # Receive one message. Returns `nil` on clean EOF (peer closed between
    # messages). Raises `ProtocolError` on any malformed message.
    def receive : Frame?
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        fds = [] of Int32
        offset = 0
        total = HEADER_SIZE
        nfds = 0
        header_ok = false
        ended = false
        loop do
          if !header_ok && offset >= HEADER_SIZE
            total, nfds = check_header(fds)
            header_ok = true
          end
          if ended && offset < total
            violation!(fds, "record ended after #{offset} bytes, the header announces #{total}")
          end
          break if header_ok && offset >= total
          n, eor = read_chunk(@rbuf.to_unsafe + offset, total - offset, fds)
          if n == 0
            return nil if offset == 0 && fds.empty?
            violation!(fds, "EOF inside a message")
          end
          violation!(fds, "descriptors attached to message data") unless fds.empty?
          offset += n
          ended = true if eor
        end

        begin
          collect_message_fds(nfds, fds) if nfds > 0
          parse_message(total, fds)
        ensure
          # The receive buffer is reused for every message and may have
          # carried secret material (an `allow_secret` rpc): do not leave it
          # behind.
          LibPrivsep.explicit_bzero(@rbuf.to_unsafe.as(Void*), total)
        end
      {% else %}
        raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
      {% end %}
    end

    # Check the libnv header in `@rbuf` against the limits. Returns the total
    # message size and the number of descriptors.
    private def check_header(fds : Array(Int32)) : {Int32, Int32}
      violation!(fds, "bad nvlist magic #{@rbuf[0]}") if @rbuf[0] != NVLIST_MAGIC
      violation!(fds, "nvlist version #{@rbuf[1]} not supported") if @rbuf[1] != NVLIST_VERSION
      if @rbuf[2] & NV_FLAG_BIG_ENDIAN != 0
        violation!(fds, "big-endian nvlist (only little-endian is accepted)")
      end
      violation!(fds, "nvlist flags #{@rbuf[2]} not accepted") if @rbuf[2] != 0_u8
      nfds = FORMAT.decode(UInt64, @rbuf[3, 8])
      size = FORMAT.decode(UInt64, @rbuf[11, 8])
      violation!(fds, "header announces #{nfds} descriptors, max_fds is #{@max_fds}") if nfds > @max_fds
      if size > (@max_frame - HEADER_SIZE).to_u64
        violation!(fds, "message of #{size} bytes exceeds max_frame #{@max_frame}")
      end
      {HEADER_SIZE + size.to_i, nfds.to_i}
    end

    # One `recvmsg`: returns the bytes read (0 on EOF) and whether the record
    # ended. Descriptors that arrive are appended to `fds`.
    private def read_chunk(dest : UInt8*, len : Int, fds : Array(Int32)) : {Int32, Bool}
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        loop do
          iov = LibC::Iovec.new(iov_base: dest.as(Void*), iov_len: LibC::SizeT.new(len))
          msg = LibC::Msghdr.new
          msg.msg_iov = pointerof(iov)
          msg.msg_iovlen = 1
          msg.msg_control = @cbuf.to_unsafe.as(Void*)
          msg.msg_controllen = @cbuf.size

          r = LibC.recvmsg(@socket.fd, pointerof(msg), LibPrivsep::MSG_CMSG_CLOEXEC)
          if r < 0
            case Errno.value
            when Errno::EAGAIN
              Crystal::EventLoop.current.wait_readable(@socket)
              next
            when Errno::EINTR
              next
            when Errno::ECONNRESET
              close_all(fds)
              return {0, false}
            else
              close_all(fds)
              raise IO::Error.from_errno("recvmsg")
            end
          end

          collect_fds(msg, fds)
          violation!(fds, "control message truncated (too many fds)") if msg.msg_flags & LibPrivsep::MSG_CTRUNC != 0
          return {r.to_i, msg.msg_flags & LibPrivsep::MSG_EOR != 0}
        end
      {% else %}
        raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
      {% end %}
    end

    # libnv sends the descriptors after the data, in one or more 1-byte
    # messages: read them until the announced number is complete.
    private def collect_message_fds(nfds : Int32, fds : Array(Int32)) : Nil
      while fds.size < nfds
        before = fds.size
        n, _ = read_chunk(@fdbyte.to_unsafe, 1, fds)
        violation!(fds, "EOF waiting for #{nfds - fds.size} descriptors") if n == 0
        violation!(fds, "descriptor message without descriptors") if fds.size == before
      end
      violation!(fds, "header announces #{nfds} descriptors, got #{fds.size}") if fds.size != nfds
    end

    # Validate the message in `@rbuf[0, total]` and turn it into a `Frame`.
    private def parse_message(total : Int32, fds : Array(Int32)) : Frame
      names = fds.empty? ? [] of String : detach_descriptors(total, fds)
      message = @rbuf[0, total]

      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        nvl = LibNv.nvlist_unpack(message.to_unsafe, message.size, 0)
        violation!(fds, "undecodable nvlist (#{total} bytes)") if nvl.null?
        begin
          kind, id, op, hello = read_meta(nvl)
        rescue ex : KeyError | OverflowError | ArgumentError
          violation!(fds, "bad message: #{ex.message}")
        rescue ex : ProtocolError
          violation!(fds, ex.message || "bad message")
        ensure
          LibNv.nvlist_destroy(nvl)
        end
        Frame.new(kind, id, op, message.dup, fds, names, hello)
      {% else %}
        raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
      {% end %}
    end

    {% if flag?(:freebsd) || flag?(:dragonfly) %}
      # The reserved keys of the unpacked message, checked: each known one
      # with its type, no unknown `_` key, exactly the keys its kind needs.
      private def read_meta(nvl : LibNv::Nvlist) : {FrameKind, UInt32, String, Hello?}
        pull = ::FreeBSD::NVList::PullParser.new(nvl)
        kind_name = nil
        id = nil
        op = nil
        process = nil
        api = nil
        wire = nil
        pull.each_key do |name, _|
          next unless name.starts_with?('_')
          case name
          when "_kind"    then kind_name = pull.read_string(name)
          when "_id"      then id = pull.read_number(name)
          when "_op"      then op = pull.read_string(name)
          when "_process" then process = pull.read_string(name)
          when "_api"     then api = pull.read_number(name)
          when "_wire"    then wire = pull.read_number(name)
          else
            raise ProtocolError.new("unknown reserved key #{name.inspect}")
          end
        end

        kind = kind_name ? FrameKind.from_wire?(kind_name) : nil
        raise ProtocolError.new("missing or unknown _kind") unless kind
        want_id = kind.call? || kind.reply? || kind.error?
        want_op = kind.call? || kind.event? || kind.control?
        raise ProtocolError.new("_id #{id ? "present" : "missing"} in #{kind_name}") if want_id != !id.nil?
        raise ProtocolError.new("_op #{op ? "present" : "missing"} in #{kind_name}") if want_op != !op.nil?
        if kind.hello?
          raise ProtocolError.new("incomplete hello") unless process && api && wire
          raise ProtocolError.new("process name is not valid") unless Wire.valid_name?(process)
          raise ProtocolError.new("wire version out of range") if wire > UInt32::MAX
          {kind, 0_u32, "", Hello.new(process, api, wire.to_u32)}
        else
          raise ProtocolError.new("hello keys in #{kind_name}") if process || api || wire
          if id
            raise ProtocolError.new("request id out of range") if id == 0 || id > UInt32::MAX
          end
          if op
            raise ProtocolError.new("operation name is not valid") unless Wire.valid_name?(op)
          end
          {kind, id ? id.to_u32 : 0_u32, op || "", nil}
        end
      end
    {% end %}

    # Turn the top-level descriptor pairs of the message in `@rbuf` into
    # number pairs and zero the header's descriptor count, so that
    # `nvlist_unpack` (which cannot take descriptors) accepts it. Returns the
    # names, in descriptor order. Any descriptor that is not a top-level pair
    # stays a descriptor in a nested nvlist or array (libnv then rejects it
    # as it has no descriptors to match).
    #
    # This walks the pairs by their lengths exactly as libnv does (nested
    # nvlists and arrays are followed to know the depth); it reads only inside
    # `@rbuf[0, total]` and can only rewrite one type byte per descriptor pair.
    # ameba:disable Metrics/CyclomaticComplexity
    private def detach_descriptors(total : Int32, fds : Array(Int32)) : Array(String)
      names = [] of String
      stack = [] of Int64 # -1: nvlist, n > 0: array with n elements left
      pos = HEADER_SIZE
      positions = [] of Int32
      while pos < total
        violation!(fds, "truncated nvpair") if total - pos < PAIR_HEADER
        type = @rbuf[pos]
        namesize = FORMAT.decode(UInt16, @rbuf[pos + 1, 2]).to_i
        datasize = FORMAT.decode(UInt64, @rbuf[pos + 3, 8])
        nitems = FORMAT.decode(UInt64, @rbuf[pos + 11, 8])
        start = pos
        pos += PAIR_HEADER
        violation!(fds, "bad name length in nvpair") if namesize < 1 || namesize > NV_NAME_MAX || namesize > total - pos
        name_at = pos
        pos += namesize
        left = (total - pos).to_u64
        violation!(fds, "nvpair data exceeds the message") if datasize > left

        case type
        when T_NULL, T_BOOL, T_NUMBER, T_STRING, T_BINARY, T_BOOL_ARRAY, T_NUMBER_ARRAY, T_STRING_ARRAY
          pos += datasize.to_i
        when T_DESCRIPTOR
          violation!(fds, "descriptor pair of #{datasize} bytes") if datasize != 8_u64
          if stack.empty?
            violation!(fds, "descriptor name is empty or reserved") if @rbuf[name_at] == '_'.ord.to_u8 || namesize == 1
            names << String.new(@rbuf[name_at, namesize - 1])
            violation!(fds, "more descriptor pairs than descriptors") if names.size > fds.size
            idx = FORMAT.decode(Int64, @rbuf[pos, 8])
            violation!(fds, "descriptor index #{idx} out of order") if idx != names.size - 1
            positions << start
          end
          pos += 8
        when T_NVLIST
          violation!(fds, "nested nvlist too deep") if stack.size >= 32
          stack << -1_i64
          violation!(fds, "truncated nested header") if total - pos < HEADER_SIZE
          pos += HEADER_SIZE
        when T_NVLIST_ARRAY
          violation!(fds, "nested nvlist too deep") if stack.size >= 32
          violation!(fds, "bad nvlist array size") if nitems == 0 || nitems > (left // PAIR_HEADER)
          stack << nitems.to_i64
          violation!(fds, "truncated nested header") if total - pos < HEADER_SIZE
          pos += HEADER_SIZE
        when T_NVLIST_UP
          violation!(fds, "unbalanced nvlist end") unless stack.last? == -1_i64
          stack.pop
        when T_ARRAY_NEXT
          remaining = stack.last? || 0_i64
          violation!(fds, "unbalanced array end") if remaining < 1
          stack[-1] = remaining - 1
          if remaining - 1 == 0
            stack.pop
          else
            violation!(fds, "truncated nested header") if total - pos < HEADER_SIZE
            pos += HEADER_SIZE
          end
        else
          violation!(fds, "unsupported nvpair type #{type}")
        end
        violation!(fds, "nvpair runs past the message") if pos > total
      end
      violation!(fds, "unterminated nested nvlist") unless stack.empty?
      violation!(fds, "header announces #{fds.size} descriptors, message has #{names.size}") if names.size != fds.size

      positions.each { |offset| @rbuf[offset] = T_NUMBER }
      FORMAT.encode(0_u64, @rbuf[3, 8])
      names
    end

    def close : Nil
      @socket.close unless @socket.closed?
    end

    def closed? : Bool
      @socket.closed?
    end

    # Write `buf` completely (looping over partial `sendmsg`s), attaching
    # `ctl` to the first chunk.
    private def send_bytes(buf : Bytes, ctl : Bytes) : Nil
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        flags = LibPrivsep::MSG_NOSIGNAL
        flags |= LibPrivsep::MSG_EOR if @seqpacket
        offset = 0
        while offset < buf.size
          iov = LibC::Iovec.new(iov_base: (buf.to_unsafe + offset).as(Void*),
            iov_len: LibC::SizeT.new(buf.size - offset))
          msg = LibC::Msghdr.new
          msg.msg_iov = pointerof(iov)
          msg.msg_iovlen = 1
          if offset == 0 && !ctl.empty?
            msg.msg_control = ctl.to_unsafe.as(Void*)
            msg.msg_controllen = ctl.size
          end
          r = LibC.sendmsg(@socket.fd, pointerof(msg), flags)
          if r < 0
            case Errno.value
            when Errno::EAGAIN, Errno::ENOBUFS
              Crystal::EventLoop.current.wait_writable(@socket)
            when Errno::EINTR
              # retry
            when Errno::EPIPE, Errno::ECONNRESET, Errno::ENOTCONN
              raise PeerGoneError.new("peer closed the connection")
            else
              raise IO::Error.from_errno("sendmsg")
            end
          else
            offset += r
          end
        end
      {% else %}
        raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
      {% end %}
    end

    # Append every SCM_RIGHTS descriptor in `msg`'s control buffer to `fds`.
    # Returns how many were added.
    private def collect_fds(msg : LibC::Msghdr, fds : Array(Int32)) : Int32
      added = 0
      pos = 0
      len = msg.msg_controllen.to_i
      while pos + CMSG_DATA <= len
        hdr = (@cbuf.to_unsafe + pos).as(LibC::Cmsghdr*)
        clen = hdr.value.cmsg_len.to_i
        break if clen < CMSG_DATA || pos + clen > len
        if hdr.value.cmsg_level == LibC::SOL_SOCKET && hdr.value.cmsg_type == LibPrivsep::SCM_RIGHTS
          n = (clen - CMSG_DATA) // sizeof(Int32)
          data = (@cbuf.to_unsafe + pos + CMSG_DATA).as(Int32*)
          n.times { |i| fds << data[i] }
          added += n
        end
        pos += Wire.align(clen)
      end
      added
    end

    private def violation!(fds : Array(Int32), reason : String) : NoReturn
      close_all(fds)
      raise ProtocolError.new(reason)
    end

    private def close_all(fds : Array(Int32)) : Nil
      fds.each { |handle| LibC.close(handle) }
      fds.clear
    end

    # Best effort: room for a couple of max-size messages so large ones go
    # out in few chunks. Failures (e.g. above kern.ipc.maxsockbuf) are fine —
    # correctness never depends on the buffer size, see the class comment.
    private def tune_buffers : Nil
      want = {@max_frame * 2, 8 << 20}.min
      [LibC::SO_SNDBUF, LibC::SO_RCVBUF].each do |opt|
        val = want
        LibC.setsockopt(@socket.fd, LibC::SOL_SOCKET, opt, pointerof(val).as(Void*), sizeof(Int32))
      end
    end
  end
end
