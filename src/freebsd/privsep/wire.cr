require "socket"
require "./lib_privsep"
require "./errors"

module FreeBSD::Privsep
  # Kind of a frame on the wire.
  enum FrameKind : UInt8
    # Handshake: first frame each side sends (process name + served API id).
    Hello = 1
    # Request: `op` is the rpc number, `id` the caller-chosen request id.
    Call = 2
    # Successful response to the `Call` with the same `id`.
    Reply = 3
    # Failed response to the `Call` with the same `id`.
    Error = 4
    # One-way notification from the serving side; `op` is the event number.
    Event = 5
    # Supervisor control message (trap reports, shutdown) on main↔child edges.
    Control = 6
  end

  # A decoded frame. Owns `fds` until they are taken (see `#take_fds`) or
  # closed (`#close_fds`).
  struct Frame
    getter kind : FrameKind
    getter id : UInt32
    getter op : UInt32
    getter payload : Bytes
    getter fds : Array(Int32)

    def initialize(@kind, @id, @op, @payload, @fds = [] of Int32)
    end

    # Close every descriptor that came with this frame.
    def close_fds : Nil
      @fds.each { |handle| LibC.close(handle) }
      @fds.clear
    end
  end

  # Framed, fd-carrying transport over one `SOCK_SEQPACKET` `UNIXSocket`.
  #
  # Frame layout (host byte order — both ends run on the same machine):
  #
  # ```text
  # version:u8 kind:u8 flags:u8 nfds:u8 id:u32 op:u32 len:u32 | payload[len]
  # ```
  #
  # File descriptors travel in an `SCM_RIGHTS` control message attached to
  # the first chunk of the record.
  #
  # **Record boundaries.** FreeBSD's AF_UNIX `SOCK_SEQPACKET` delimits records
  # with `MSG_EOR`, but a non-blocking `sendmsg` whose record does not fit the
  # peer's buffer is accepted *partially* (and only the chunk that completes
  # the record carries `MSG_EOR`). The sender therefore loops until the whole
  # record is out while holding the write lock (so records never interleave),
  # and the receiver reassembles chunks until it sees `MSG_EOR`. Anything that
  # does not add up — no `MSG_EOR` within `max_frame`, a truncated control
  # message, fds on a continuation chunk, a header that disagrees with the
  # received size — raises `ProtocolError`, and every descriptor received
  # with the bad record is closed first.
  #
  # All I/O is non-blocking through Crystal's event loop, so many fibers can
  # share one `Wire` (sends are serialized; receive from a single fiber).
  class Wire
    HEADER_SIZE =   16
    VERSION     = 1_u8
    private FORMAT      = IO::ByteFormat::SystemEndian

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

    getter socket : UNIXSocket
    getter max_frame : Int32
    getter max_fds : Int32

    @rbuf : Bytes
    @cbuf : Bytes
    @wmutex = Mutex.new

    def initialize(@socket : UNIXSocket, @max_frame : Int32 = 1 << 20, @max_fds : Int32 = 4)
      # One spare byte: filling the whole buffer without seeing MSG_EOR means
      # the record is larger than max_frame.
      @rbuf = Bytes.new(HEADER_SIZE + @max_frame + 1)
      # Room for max_fds descriptors; with less room the kernel sets
      # MSG_CTRUNC (and disposes of the extra rights), which we trap on.
      @cbuf = Bytes.new(Wire.cmsg_space(sizeof(Int32) * {@max_fds, 1}.max))
      @socket.read_timeout = nil
      @socket.write_timeout = nil
      tune_buffers
    end

    # Send one frame. `fds` are borrowed: the caller still owns and closes
    # them (the kernel duplicates them into the peer on success).
    def send(kind : FrameKind, id : UInt32, op : UInt32, payload : Bytes = Bytes.empty,
             fds : Array(Int32) = [] of Int32) : Nil
      raise Error.new("frame payload of #{payload.size} bytes exceeds max_frame #{@max_frame}") if payload.size > @max_frame
      raise Error.new("frame carries #{fds.size} fds, max_fds is #{@max_fds}") if fds.size > @max_fds

      buf = Bytes.new(HEADER_SIZE + payload.size)
      buf[0] = VERSION
      buf[1] = kind.value
      buf[2] = 0_u8
      buf[3] = fds.size.to_u8
      FORMAT.encode(id, buf[4, 4])
      FORMAT.encode(op, buf[8, 4])
      FORMAT.encode(payload.size.to_u32, buf[12, 4])
      payload.copy_to(buf[HEADER_SIZE, payload.size]) unless payload.empty?

      begin
        @wmutex.synchronize { send_record(buf, fds) }
      ensure
        {% if flag?(:freebsd) || flag?(:dragonfly) %}
          LibPrivsep.explicit_bzero(buf.to_unsafe.as(Void*), buf.size)
        {% end %}
      end
    end

    # Receive one frame. Returns `nil` on clean EOF (peer closed between
    # records). Raises `ProtocolError` on any malformed record.
    def receive : Frame?
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        offset = 0
        fds = [] of Int32
        chunk = 0
        loop do
          iov = LibC::Iovec.new(iov_base: (@rbuf.to_unsafe + offset).as(Void*),
            iov_len: LibC::SizeT.new(@rbuf.size - offset))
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
              violation!(fds, "connection reset mid-record") if offset > 0
              return nil
            else
              close_all(fds)
              raise IO::Error.from_errno("recvmsg")
            end
          end

          got = collect_fds(msg, fds)
          violation!(fds, "control message truncated (too many fds)") if msg.msg_flags & LibPrivsep::MSG_CTRUNC != 0
          violation!(fds, "fds on a continuation chunk") if got > 0 && chunk > 0

          if r == 0
            return nil if offset == 0 && fds.empty?
            violation!(fds, "EOF inside a record")
          end

          offset += r
          chunk += 1
          break if msg.msg_flags & LibPrivsep::MSG_EOR != 0
          violation!(fds, "record exceeds max_frame (#{@max_frame} bytes)") if offset >= @rbuf.size
        end

        begin
          parse_frame(offset, fds)
        ensure
          # The receive buffer is reused for every frame and may have carried
          # secret material (an `allow_secret` rpc): do not leave it behind.
          LibPrivsep.explicit_bzero(@rbuf.to_unsafe.as(Void*), offset)
        end
      {% else %}
        raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
      {% end %}
    end

    private def parse_frame(offset : Int32, fds : Array(Int32)) : Frame
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        violation!(fds, "short header (#{offset} bytes)") if offset < HEADER_SIZE
        violation!(fds, "wire version #{@rbuf[0]} != #{VERSION}") if @rbuf[0] != VERSION
        kind = FrameKind.from_value?(@rbuf[1]) || violation!(fds, "unknown frame kind #{@rbuf[1]}")
        nfds = @rbuf[3].to_i
        id = FORMAT.decode(UInt32, @rbuf[4, 4])
        op = FORMAT.decode(UInt32, @rbuf[8, 4])
        len = FORMAT.decode(UInt32, @rbuf[12, 4])
        violation!(fds, "payload of #{len} bytes exceeds max_frame #{@max_frame}") if len > @max_frame
        violation!(fds, "length field #{len} != payload size #{offset - HEADER_SIZE}") if len.to_i64 != offset - HEADER_SIZE
        violation!(fds, "header announces #{nfds} fds, got #{fds.size}") if nfds != fds.size

        Frame.new(kind, id, op, @rbuf[HEADER_SIZE, len].dup, fds)
      {% else %}
        raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
      {% end %}
    end

    def close : Nil
      @socket.close unless @socket.closed?
    end

    def closed? : Bool
      @socket.closed?
    end

    private def send_record(buf : Bytes, fds : Array(Int32)) : Nil
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        ctl = Bytes.empty
        unless fds.empty?
          ctl = Bytes.new(Wire.cmsg_space(sizeof(Int32) * fds.size))
          hdr = ctl.to_unsafe.as(LibC::Cmsghdr*)
          hdr.value.cmsg_len = (CMSG_DATA + sizeof(Int32) * fds.size).to_u32
          hdr.value.cmsg_level = LibC::SOL_SOCKET
          hdr.value.cmsg_type = LibPrivsep::SCM_RIGHTS
          (ctl.to_unsafe + CMSG_DATA).as(Int32*).copy_from(fds.to_unsafe, fds.size)
        end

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
          r = LibC.sendmsg(@socket.fd, pointerof(msg), LibPrivsep::MSG_EOR | LibPrivsep::MSG_NOSIGNAL)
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

    # Best effort: room for a couple of max-size records so large frames go
    # out in few chunks. Failures (e.g. above kern.ipc.maxsockbuf) are fine —
    # correctness never depends on the buffer size, see the class comment.
    private def tune_buffers : Nil
      want = {(HEADER_SIZE + @max_frame) * 2, 8 << 20}.min
      [LibC::SO_SNDBUF, LibC::SO_RCVBUF].each do |opt|
        val = want
        LibC.setsockopt(@socket.fd, LibC::SOL_SOCKET, opt, pointerof(val).as(Void*), sizeof(Int32))
      end
    end
  end
end
