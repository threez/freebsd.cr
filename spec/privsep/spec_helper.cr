require "../spec_helper"
require "../../src/freebsd/privsep"

# Captures traps instead of exiting the spec runner. Every edge/service spec
# runs with this handler installed (see `with_trap_capture`).
class TrapLog
  getter events = Channel(FreeBSD::Privsep::TrapEvent).new(64)

  def next(timeout : Time::Span = 2.seconds) : FreeBSD::Privsep::TrapEvent
    select
    when event = @events.receive
      event
    when timeout(timeout)
      raise "no trap within #{timeout}"
    end
  end

  def none?(within : Time::Span = 100.milliseconds) : Bool
    select
    when @events.receive
      false
    when timeout(within)
      true
    end
  end
end

def with_trap_capture(&) : Nil
  log = TrapLog.new
  FreeBSD::Privsep.on_trap { |event| log.events.send(event) }
  begin
    yield log
  ensure
    FreeBSD::Privsep.reset_handlers
  end
end

def seqpacket_pair : {UNIXSocket, UNIXSocket}
  UNIXSocket.pair(Socket::Type::SEQPACKET)
end

# Send a raw record (no framing help) with MSG_EOR, optionally carrying fds.
def send_raw_record(sock : UNIXSocket, data : Bytes, fds : Array(Int32) = [] of Int32) : Nil
  iov = LibC::Iovec.new(iov_base: data.to_unsafe.as(Void*), iov_len: LibC::SizeT.new(data.size))
  msg = LibC::Msghdr.new
  msg.msg_iov = pointerof(iov)
  msg.msg_iovlen = 1
  # Allocated up front (even if unused) so the buffer stays referenced
  # until sendmsg returns.
  ctl = Bytes.new(FreeBSD::Privsep::Wire.cmsg_space(4 * {fds.size, 1}.max))
  unless fds.empty?
    data_off = FreeBSD::Privsep::Wire.align(12)
    hdr = ctl.to_unsafe.as(LibC::Cmsghdr*)
    hdr.value.cmsg_len = (data_off + 4 * fds.size).to_u32
    hdr.value.cmsg_level = LibC::SOL_SOCKET
    hdr.value.cmsg_type = 1 # SCM_RIGHTS
    (ctl.to_unsafe + data_off).as(Int32*).copy_from(fds.to_unsafe, fds.size)
    msg.msg_control = ctl.to_unsafe.as(Void*)
    msg.msg_controllen = ctl.size
  end
  r = LibC.sendmsg(sock.fd, pointerof(msg), 0x8) # MSG_EOR
  raise IO::Error.from_errno("sendmsg") if r < 0
end

# Build a frame header + payload by hand.
def raw_frame(kind : UInt8, id : UInt32, op : UInt32, payload : Bytes,
              nfds : UInt8 = 0_u8, version : UInt8 = 1_u8, len : UInt32? = nil) : Bytes
  buf = Bytes.new(16 + payload.size)
  buf[0] = version
  buf[1] = kind
  buf[2] = 0_u8
  buf[3] = nfds
  IO::ByteFormat::SystemEndian.encode(id, buf[4, 4])
  IO::ByteFormat::SystemEndian.encode(op, buf[8, 4])
  IO::ByteFormat::SystemEndian.encode(len || payload.size.to_u32, buf[12, 4])
  payload.copy_to(buf[16, payload.size])
  buf
end

def fd_open?(fd : Int32) : Bool
  LibC.fcntl(fd, LibC::F_GETFD) != -1
end
