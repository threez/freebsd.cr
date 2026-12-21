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

# --- hand-built libnv messages (for hostile peers) ---------------------

private NV_LE = IO::ByteFormat::LittleEndian

# One packed nvpair: header (type, namesize, datasize, nitems), name, data.
def nv_pair(type : UInt8, name : String, data : Bytes = Bytes.empty, datasize : UInt64? = nil, nitems : UInt64 = 0_u64) : Bytes
  buf = Bytes.new(19 + name.bytesize + 1 + data.size)
  buf[0] = type
  NV_LE.encode((name.bytesize + 1).to_u16, buf[1, 2])
  NV_LE.encode(datasize || data.size.to_u64, buf[3, 8])
  NV_LE.encode(nitems, buf[11, 8])
  name.to_slice.copy_to(buf[19, name.bytesize])
  data.copy_to(buf[19 + name.bytesize + 1, data.size])
  buf
end

def nv_string(name : String, value : String) : Bytes
  data = Bytes.new(value.bytesize + 1)
  value.to_slice.copy_to(data[0, value.bytesize])
  nv_pair(4_u8, name, data)
end

def nv_number(name : String, value : UInt64) : Bytes
  data = Bytes.new(8)
  NV_LE.encode(value, data)
  nv_pair(3_u8, name, data)
end

# A whole message: libnv header + the pairs.
def nv_message(pairs : Array(Bytes), descriptors : UInt64 = 0_u64, size : UInt64? = nil,
               magic : UInt8 = 0x6c_u8, version : UInt8 = 0_u8, flags : UInt8 = 0_u8) : Bytes
  body = pairs.sum(&.size)
  buf = Bytes.new(19 + body)
  buf[0] = magic
  buf[1] = version
  buf[2] = flags
  NV_LE.encode(descriptors, buf[3, 8])
  NV_LE.encode(size || body.to_u64, buf[11, 8])
  pos = 19
  pairs.each do |pair|
    pair.copy_to(buf[pos, pair.size])
    pos += pair.size
  end
  buf
end

# A well-formed message of the given kind, as a peer would send it.
def raw_message(kind : String, id : UInt64? = nil, op : String? = nil, extra : Array(Bytes) = [] of Bytes) : Bytes
  pairs = [nv_string("_kind", kind)]
  pairs << nv_number("_id", id) if id
  pairs << nv_string("_op", op) if op
  nv_message(pairs + extra)
end

def raw_hello(process : String, serves : UInt64 = 0_u64) : Bytes
  nv_message([nv_string("_kind", "hello"), nv_string("_process", process), nv_number("_api", serves), nv_number("_wire", 2_u64)])
end

# An empty packed nvlist (the arguments of a call without arguments).
def empty_nvlist : Bytes
  nv_message([] of Bytes)
end

def fd_open?(fd : Int32) : Bool
  LibC.fcntl(fd, LibC::F_GETFD) != -1
end
