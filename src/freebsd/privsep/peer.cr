require "socket"
require "./lib_privsep"
require "./errors"

module FreeBSD::Privsep
  # Credentials of the process on the other end of a Unix socket, as the
  # kernel recorded them when the socket was connected (`LOCAL_PEERCRED`).
  # For the sockets of a `Sandbox.define` graph (`socketpair`) these are the
  # credentials of the process that created the pair (the supervising main
  # process), not of the child: identify a graph peer by `Edge#peer` instead.
  record PeerCredentials, uid : UInt32, gids : Array(UInt32), pid : Int32

  # Credentials of the peer of a connected Unix socket (`LOCAL_PEERCRED`).
  def self.peer_credentials(socket : Socket) : PeerCredentials
    {% if flag?(:freebsd) %}
      buf = Bytes.new(128)
      len = LibC::SocklenT.new(buf.size)
      if LibC.getsockopt(socket.fd, LibPrivsep::SOL_LOCAL, LibPrivsep::LOCAL_PEERCRED, buf.to_unsafe.as(Void*), pointerof(len)) != 0
        raise IO::Error.from_errno("getsockopt(LOCAL_PEERCRED)")
      end
      # struct xucred: version:u32 uid:u32 ngroups:i16 groups[16]:u32 pid at 80
      raise Error.new("short xucred (#{len} bytes)") if len < 76
      format = IO::ByteFormat::SystemEndian
      version = format.decode(UInt32, buf[0, 4])
      raise Error.new("unknown xucred version #{version}") unless version == 0
      uid = format.decode(UInt32, buf[4, 4])
      ngroups = format.decode(Int16, buf[8, 2])
      raise Error.new("bad xucred group count #{ngroups}") unless 0 <= ngroups <= 16
      gids = Array(UInt32).new(ngroups) { |i| format.decode(UInt32, buf[12 + 4 * i, 4]) }
      pid = len >= 84 ? format.decode(Int32, buf[80, 4]) : 0
      PeerCredentials.new(uid, gids, pid)
    {% else %}
      raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
    {% end %}
  end
end
