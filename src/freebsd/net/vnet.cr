require "socket"

lib LibNet
  fun jail_attach(jid : Int32) : Int32
end

module FreeBSD::Net
  # The network stack of a vnet jail, for running `FreeBSD::Net` calls
  # there from the host: listing and configuring the jail's interfaces,
  # addresses and routes.
  #
  # A socket works in the vnet it was created in. `Vnet.open` forks a
  # child that enters the jail (`jail_attach(2)`), opens a netlink and an
  # ioctl socket there, hands them back over a socket pair (`SCM_RIGHTS`)
  # and exits. `#use` then sends every `Net` call of the current fiber
  # through them. Needs root.
  #
  # ```
  # FreeBSD::Net.in_vnet(jail) do
  #   FreeBSD::Net.interface("lo0").update { address "127.0.0.1/8"; up }
  #   FreeBSD::Net.interface("epair0b").update { address "192.0.2.2/24"; up }
  #   FreeBSD::Net.set_default_route("192.0.2.1")
  # end
  # ```
  class Vnet
    getter jid : Int32
    @netlink : Int32
    @socket : Int32
    @closed = false

    @@current = {} of Fiber => Vnet
    @@lock = Mutex.new

    private OP_ATTACH  = 1
    private OP_SOCKET  = 2
    private OP_DGRAM   = 3
    private OP_NO_VNET = 4
    private AF_UNIX    = 1
    private SOCK_DGRAM = 2
    private SCM_RIGHTS = 1
    # Received descriptors are close-on-exec (NET-1).
    private MSG_CMSG_CLOEXEC = 0x40000
    private SOL_SOCKET       =  0xffff
    # CMSG_DATA offset and CMSG_SPACE for two descriptors (LP64).
    private CMSG_HEADER = 16
    private CMSG_SPACE  = 24

    def initialize(@jid : Int32, @netlink : Int32, @socket : Int32)
    end

    # Opens the network stack of jail `jid`. Raises `NotFoundError` when
    # there is no such jail, `PermissionError` when not root.
    #
    # Forks the process to enter the jail, which needs the single-threaded
    # runtime: compile with `-D without_mt`.
    def self.open(jid : Int) : Vnet
      {% if flag?(:freebsd) %}
        {% raise("Net::Vnet.open forks and needs the single-threaded runtime; compile with `-D without_mt`") unless flag?(:without_mt) %}
        pair = StaticArray(Int32, 2).new(-1)
        raise Error.from_errno("socketpair") if LibC.socketpair(AF_UNIX, SOCK_DGRAM, 0, pair.to_unsafe) != 0
        pid = LibC.fork
        if pid < 0
          errno = Errno.value
          LibC.close(pair[0])
          LibC.close(pair[1])
          raise Error.from_errno("fork", errno)
        end
        if pid == 0
          LibC.close(pair[0])
          child(jid.to_i32, pair[1])
        end
        LibC.close(pair[1])
        begin
          receive(jid.to_i32, pair[0])
        ensure
          LibC.close(pair[0])
          status = 0
          # Crystal's SIGCHLD handler may have reaped it already (ECHILD).
          while LibC.waitpid(pid, pointerof(status), 0) < 0 && Errno.value.eintr?
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Accepts anything with a `jid` (a `FreeBSD::Jail::Handle`).
    def self.open(jail) : Vnet
      open(jail.jid)
    end

    # The vnet `#use` installed in the current fiber, if any.
    def self.current : Vnet?
      @@lock.synchronize { @@current[Fiber.current]? }
    end

    # Runs the block with every `Net` call of this fiber going to the
    # jail's network stack. Fibers spawned in the block run on the host.
    def use(& : -> T) : T forall T
      raise InvalidError.new("vnet", "the vnet of jail #{@jid} is closed") if @closed
      fiber = Fiber.current
      previous = @@lock.synchronize do
        old = @@current[fiber]?
        @@current[fiber] = self
        old
      end
      begin
        FreeBSD::Netlink.using(FreeBSD::Netlink::NETLINK_ROUTE, @netlink) { yield }
      ensure
        @@lock.synchronize do
          previous ? (@@current[fiber] = previous) : @@current.delete(fiber)
        end
      end
    end

    # :nodoc:
    # The datagram socket for interface ioctls.
    def socket_fd : Int32
      @socket
    end

    def closed? : Bool
      @closed
    end

    def close : Nil
      return if @closed
      @closed = true
      LibC.close(@netlink)
      LibC.close(@socket)
    end

    def finalize
      close
    end

    {% if flag?(:freebsd) %}
      # Child side: only system calls from here on, then _exit. Sends
      # {op, errno} and, on success, the two sockets.
      private def self.child(jid : Int32, channel : Int32) : NoReturn
        op = 0
        errno = 0
        fds = StaticArray(Int32, 2).new(-1)
        vnet = 0_i32
        size = LibC::SizeT.new(sizeof(Int32))
        if LibNet.jail_attach(jid) != 0
          op, errno = OP_ATTACH, Errno.value.value
        elsif LibC.sysctlbyname("security.jail.vnet", pointerof(vnet).as(Void*), pointerof(size), nil, 0) != 0 || vnet == 0
          # Without its own vnet the jail shares the host's network stack.
          op, errno = OP_NO_VNET, Errno::EINVAL.value
        else
          fds[0] = LibNet.socket(FreeBSD::Netlink::AF_NETLINK, FreeBSD::Netlink::SOCK_RAW | FreeBSD::Netlink::SOCK_CLOEXEC, FreeBSD::Netlink::NETLINK_ROUTE)
          if fds[0] < 0
            op, errno = OP_SOCKET, Errno.value.value
          else
            fds[1] = LibNet.socket(AF_INET, SOCK_DGRAM | FreeBSD::Netlink::SOCK_CLOEXEC, 0)
            fds[1] = LibNet.socket(AF_UNIX, SOCK_DGRAM | FreeBSD::Netlink::SOCK_CLOEXEC, 0) if fds[1] < 0
            op, errno = OP_DGRAM, Errno.value.value if fds[1] < 0
          end
        end
        data = StaticArray[op, errno]
        iov = LibC::Iovec.new(iov_base: data.to_unsafe.as(Void*), iov_len: LibC::SizeT.new(sizeof(typeof(data))))
        control = StaticArray(UInt8, CMSG_SPACE).new(0_u8)
        msg = LibC::Msghdr.new
        msg.msg_iov = pointerof(iov)
        msg.msg_iovlen = 1
        if op == 0
          header = control.to_unsafe.as(LibC::Cmsghdr*)
          header.value.cmsg_len = (CMSG_HEADER + 2 * sizeof(Int32)).to_u32
          header.value.cmsg_level = SOL_SOCKET
          header.value.cmsg_type = SCM_RIGHTS
          (control.to_unsafe + CMSG_HEADER).as(Int32*).copy_from(fds.to_unsafe, 2)
          msg.msg_control = control.to_unsafe.as(Void*)
          msg.msg_controllen = CMSG_SPACE
        end
        LibC.sendmsg(channel, pointerof(msg), 0)
        LibC._exit(op == 0 ? 0 : 1)
      end

      private def self.receive(jid : Int32, channel : Int32) : Vnet
        data = StaticArray(Int32, 2).new(0)
        iov = LibC::Iovec.new(iov_base: data.to_unsafe.as(Void*), iov_len: LibC::SizeT.new(sizeof(typeof(data))))
        control = StaticArray(UInt8, 64).new(0_u8)
        msg = LibC::Msghdr.new
        msg.msg_iov = pointerof(iov)
        msg.msg_iovlen = 1
        msg.msg_control = control.to_unsafe.as(Void*)
        msg.msg_controllen = control.size
        received = 0
        loop do
          received = LibC.recvmsg(channel, pointerof(msg), MSG_CMSG_CLOEXEC)
          break unless received < 0 && Errno.value.eintr?
        end
        raise Error.from_errno("recvmsg") if received < 0
        fds = [] of Int32
        if msg.msg_controllen >= CMSG_HEADER
          header = control.to_unsafe.as(LibC::Cmsghdr*)
          if header.value.cmsg_level == SOL_SOCKET && header.value.cmsg_type == SCM_RIGHTS
            count = (header.value.cmsg_len.to_i - CMSG_HEADER) // sizeof(Int32)
            count.times { |index| fds << (control.to_unsafe + CMSG_HEADER).as(Int32*)[index] }
          end
        end
        if received < sizeof(typeof(data)) || data[0] != 0 || fds.size != 2
          fds.each { |fd| LibC.close(fd) }
          raise failure(jid, received < sizeof(typeof(data)) ? OP_ATTACH : data[0], Errno.new(data[1] == 0 ? Errno::EIO.value : data[1]))
        end
        new(jid, fds[0], fds[1])
      end

      private def self.failure(jid : Int32, op : Int32, errno : Errno) : Error
        case op
        when OP_ATTACH
          if errno.einval? || errno.enoent?
            NotFoundError.new("jail_attach", "jail_attach: jail #{jid} not found", errno)
          else
            Error.from_errno("jail_attach", errno, "jail #{jid}")
          end
        when OP_NO_VNET then InvalidError.new("vnet", "jail #{jid} has no vnet of its own", errno)
        when OP_SOCKET  then Error.from_errno("socket(AF_NETLINK)", errno, "jail #{jid}")
        else                 Error.from_errno("socket", errno, "jail #{jid}")
        end
      end
    {% end %}
  end

  # Opens the network stack of a vnet jail (a jid or a
  # `FreeBSD::Jail::Handle`), runs the block with every `Net` call going
  # there, and closes it again. See `Vnet`.
  def self.in_vnet(jail, & : -> T) : T forall T
    vnet = Vnet.open(jail)
    begin
      vnet.use { yield }
    ensure
      vnet.close
    end
  end
end
