require "socket"
require "./lib_privsep"
require "./wire"

module FreeBSD::Privsep::Graph
  # The privileged launcher of a graph with `restart:` processes.
  #
  # Starting a process again means `execve`, and a process in capability mode
  # (or one that dropped root) can neither exec nor regain the rights the
  # child needs (`bind` on a low port, `chroot`, `user`). So the graph forks
  # one small helper before anything else, while the program still runs with
  # the rights it was started with: the **spawner**. It is the one place that
  # starts restartable processes after the runtime is up, which lets main be
  # sandboxed and unprivileged.
  #
  # The spawner is deliberately dumb. It runs no Crystal runtime (plain
  # blocking libc calls only), knows nothing but a fixed table built before
  # main did anything, and understands one request: a single byte, the index
  # into that table. For that entry it makes a socketpair, `pdfork`s and
  # `execve`s the executable with its original arguments (the table holds
  # the environment too, with `FREEBSD_PRIVSEP_RESPAWN=name:pair:side`; the
  # child's end of the socketpair arrives as descriptor 3, everything else
  # is closed). It answers with a status byte and two descriptors: the
  # process descriptor and main's end of the socketpair. It keeps neither.
  # A compromised main can therefore only restart the processes the
  # declaration lists, with the declared arguments, never run anything else.
  #
  # It exits when main's socket reaches EOF, and it is itself a process
  # descriptor child of main, so the kernel ends it with main. The process
  # descriptors it hands out are main's alone: when main goes, every
  # restartable child it started goes with it.
  # Raised by `Spawner.request` when the spawner process itself is gone.
  class SpawnerGoneError < Error
  end

  module Spawner
    # One restartable process: name, index of its pair, side of the child.
    alias Entry = {String, Int32, Int32}

    @@fd = -1
    @@lock : Mutex? = nil

    # :nodoc:
    # Pre-runtime, from the graph's `main_user_code` frame, before any pair
    # or child exists. Returns in main; the spawner never returns.
    def self.start(argc : Int32, argv : UInt8**, entries : Array(Entry)) : Nil
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        sockets = uninitialized LibC::Int[2]
        if LibC.socketpair(LibC::AF_UNIX, LibC::SOCK_SEQPACKET | LibC::SOCK_CLOEXEC, 0, sockets) != 0
          raise ::FreeBSD::Capsicum::Error.from_errno("socketpair")
        end
        pd = ::FreeBSD::Capsicum.pdfork do
          LibC.close(sockets[0])
          ::FreeBSD::Casper::Helper.detach!
          {% if flag?(:freebsd) %}
            LibC.setproctitle("%s", "spawner".to_unsafe) # "<progname>: spawner"
          {% end %}
          ::FreeBSD::Privsep.harden! rescue nil
          serve(sockets[1], argc, argv, entries)
        end
        LibC.close(sockets[1])
        Graph.pds << pd
        @@fd = sockets[0]
      {% end %}
    end

    # :nodoc:
    # Main's end of the spawner socket, closed in every child (a graph child
    # must not be able to ask for restarts).
    def self.close_in_child : Nil
      LibC.close(@@fd) if @@fd >= 0
      @@fd = -1
    end

    {% if flag?(:freebsd) || flag?(:dragonfly) %}
      # Offset of the descriptors inside a control message (`CMSG_DATA`) and
      # the size of one carrying *count* descriptors.
      private def self.control_data : Int32
        align = sizeof(LibC::SizeT)
        (sizeof(LibC::Cmsghdr) + align - 1) & ~(align - 1)
      end

      private def self.control_size(count : Int32) : Int32
        align = sizeof(LibC::SizeT)
        control_data + ((sizeof(Int32) * count + align - 1) & ~(align - 1))
      end

      # The spawner process: never returns.
      private def self.serve(fd : Int32, argc : Int32, argv : UInt8**, entries : Array(Entry)) : Int32
        path = ::Process.executable_path || String.new(argv[0])
        args = Array(String).new(argc) { |i| String.new(argv[i]) }
        # Everything the forked children need is built now: after the fork
        # they may only call async-signal-safe functions until `execve`.
        argvs = args.map(&.to_unsafe) << Pointer(UInt8).null
        envps = entries.map do |entry|
          env = ::ENV.map { |key, value| "#{key}=#{value}" }
          env << "#{ENV_RESPAWN}=#{entry[0]}:#{entry[1]}:#{entry[2]}"
          env.map(&.to_unsafe) << Pointer(UInt8).null
        end
        empty = uninitialized LibC::SigsetT
        LibC.sigemptyset(pointerof(empty))
        request = Bytes.new(1)
        reply = Bytes.new(1)

        loop do
          iov = LibC::Iovec.new(iov_base: request.to_unsafe.as(Void*), iov_len: 1)
          msg = LibC::Msghdr.new
          msg.msg_iov = pointerof(iov)
          msg.msg_iovlen = 1
          got = LibC.recvmsg(fd, pointerof(msg), 0)
          if got < 0
            next if Errno.value.eintr?
            LibC._exit(1)
          end
          LibC._exit(0) if got == 0 # main is gone

          index = request[0].to_i
          fds = [] of Int32
          reply[0] = 1_u8
          if index < entries.size
            pair = uninitialized LibC::Int[2]
            if LibC.socketpair(LibC::AF_UNIX, LibC::SOCK_SEQPACKET | LibC::SOCK_CLOEXEC, 0, pair) == 0
              pd_fd = 0
              pid = LibPdfork.pdfork(pointerof(pd_fd), LibPdfork::PD_CLOEXEC)
              if pid == 0
                if pair[1] == RESPAWN_FD
                  LibC.fcntl(RESPAWN_FD, LibC::F_SETFD, 0)
                else
                  LibC.dup2(pair[1], RESPAWN_FD) # clears close-on-exec
                end
                LibPrivsep.closefrom(RESPAWN_FD + 1)
                LibPrivsep.sigprocmask(LibPrivsep::SIG_SETMASK, pointerof(empty), nil)
                LibC.execve(path.to_unsafe, argvs.to_unsafe, envps[index].to_unsafe)
                LibC._exit(127)
              elsif pid > 0
                reply[0] = 0_u8
                fds << pd_fd << pair[0]
              end
              LibC.close(pair[1])
              LibC.close(pair[0]) if pid < 0
            end
          end

          iov = LibC::Iovec.new(iov_base: reply.to_unsafe.as(Void*), iov_len: 1)
          msg = LibC::Msghdr.new
          msg.msg_iov = pointerof(iov)
          msg.msg_iovlen = 1
          # Not `Wire.control_for`: its constants are computed by the runtime,
          # which this process never starts.
          control = Bytes.new(fds.empty? ? 0 : control_size(fds.size))
          unless control.empty?
            header = control.to_unsafe.as(LibC::Cmsghdr*)
            header.value.cmsg_len = (control_data + sizeof(Int32) * fds.size).to_u32
            header.value.cmsg_level = LibC::SOL_SOCKET
            header.value.cmsg_type = LibPrivsep::SCM_RIGHTS
            (control.to_unsafe + control_data).as(Int32*).copy_from(fds.to_unsafe, fds.size)
          end
          unless control.empty?
            msg.msg_control = control.to_unsafe.as(Void*)
            msg.msg_controllen = control.size
          end
          sent = LibC.sendmsg(fd, pointerof(msg), LibPrivsep::MSG_NOSIGNAL)
          fds.each { |descriptor| LibC.close(descriptor) } # main has its own copies now
          LibC._exit(1) if sent < 0 && !Errno.value.eintr?
        end
        0
      end
    {% end %}

    # Ask the spawner to start entry *index*. Returns the process descriptor
    # and main's end of the edge socket. Raises `Error` when the spawner
    # failed or is gone.
    def self.request(index : Int32) : {::FreeBSD::Capsicum::ProcessDescriptor, UNIXSocket}
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        raise SpawnerGoneError.new("no spawner") if @@fd < 0
        socket = (@@socket ||= UNIXSocket.new(fd: @@fd, type: Socket::Type::SEQPACKET).tap { Socket.set_blocking(@@fd, false) })
        lock = (@@lock ||= Mutex.new)
        lock.synchronize do
          byte = Bytes.new(1)
          byte[0] = index.to_u8
          loop do
            iov = LibC::Iovec.new(iov_base: byte.to_unsafe.as(Void*), iov_len: 1)
            msg = LibC::Msghdr.new
            msg.msg_iov = pointerof(iov)
            msg.msg_iovlen = 1
            r = LibC.sendmsg(@@fd, pointerof(msg), LibPrivsep::MSG_NOSIGNAL)
            break if r >= 0
            case Errno.value
            when Errno::EAGAIN then Crystal::EventLoop.current.wait_writable(socket)
            when Errno::EINTR  then next
            else                    raise SpawnerGoneError.new("spawner is gone (#{Errno.value})")
            end
          end

          control = Bytes.new(Wire.cmsg_space(2 * sizeof(Int32)))
          reply = Bytes.new(1)
          loop do
            iov = LibC::Iovec.new(iov_base: reply.to_unsafe.as(Void*), iov_len: 1)
            msg = LibC::Msghdr.new
            msg.msg_iov = pointerof(iov)
            msg.msg_iovlen = 1
            msg.msg_control = control.to_unsafe.as(Void*)
            msg.msg_controllen = control.size
            r = LibC.recvmsg(@@fd, pointerof(msg), LibPrivsep::MSG_CMSG_CLOEXEC)
            if r < 0
              case Errno.value
              when Errno::EAGAIN then Crystal::EventLoop.current.wait_readable(socket)
              when Errno::EINTR  then next
              else                    raise SpawnerGoneError.new("spawner is gone (#{Errno.value})")
              end
            else
              raise SpawnerGoneError.new("spawner is gone (EOF)") if r == 0
              fds = [] of Int32
              pos = 0
              while pos + Wire.cmsg_space(0) <= msg.msg_controllen.to_i
                hdr = (control.to_unsafe + pos).as(LibC::Cmsghdr*)
                clen = hdr.value.cmsg_len.to_i
                break if clen < Wire.cmsg_space(0)
                if hdr.value.cmsg_level == LibC::SOL_SOCKET && hdr.value.cmsg_type == LibPrivsep::SCM_RIGHTS
                  count = (clen - Wire.cmsg_space(0)) // sizeof(Int32)
                  data = (control.to_unsafe + pos + Wire.cmsg_space(0)).as(Int32*)
                  count.times { |i| fds << data[i] }
                end
                pos += Wire.align(clen)
              end
              if reply[0] != 0_u8 || fds.size != 2
                fds.each { |descriptor| LibC.close(descriptor) }
                raise Error.new("spawner could not start the process")
              end
              Socket.set_blocking(fds[1], false)
              pid = ::LibC::PidT.new(0)
              LibPdfork.pdgetpid(fds[0], pointerof(pid))
              return {::FreeBSD::Capsicum::ProcessDescriptor.new(fds[0], pid.to_i64),
                      UNIXSocket.new(fd: fds[1], type: Socket::Type::SEQPACKET)}
            end
          end
        end
      {% else %}
        raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
      {% end %}
    end

    @@socket : UNIXSocket? = nil
  end
end
