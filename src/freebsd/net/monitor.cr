require "socket"

module FreeBSD::Net
  # One change a `Monitor` saw: a route, ARP/NDP entry or nexthop object
  # that was added (or changed) or deleted.
  struct Change
    getter object : Route | Neighbor | NexthopObject

    def initialize(@added : Bool, @object)
    end

    # Added or changed (`RTM_NEW*`).
    def added? : Bool
      @added
    end

    # Deleted (`RTM_DEL*`).
    def deleted? : Bool
      !@added
    end

    def route : Route?
      @object.as?(Route)
    end

    def neighbor : Neighbor?
      @object.as?(Neighbor)
    end

    def nexthop : NexthopObject?
      @object.as?(NexthopObject)
    end

    # `"add default via 192.0.2.1 dev em0"`, like `route monitor`.
    def to_s(io : IO) : Nil
      io << (added? ? "add " : "delete ") << @object
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Net::Change " << self << '>'
    end
  end

  # Watches the kernel's routing tables, ARP/NDP tables and nexthop objects
  # (rtnetlink multicast groups, like `route monitor`). Opened with
  # `Net.monitor`. Reading waits without blocking other fibers.
  #
  # ```
  # monitor = FreeBSD::Net.monitor(:routes, :neighbors)
  # spawn { monitor.each { |change| puts change } }
  # ...
  # monitor.close
  # ```
  #
  # The monitor sees the vnet it was opened in.
  class Monitor
    # What a monitor can watch, and the rtnetlink groups behind it.
    GROUPS = {
      routes:       [7, 11], # RTNLGRP_IPV4_ROUTE, RTNLGRP_IPV6_ROUTE
      inet_routes:  [7],
      inet6_routes: [11],
      neighbors:    [3],  # RTNLGRP_NEIGH
      nexthops:     [32], # RTNLGRP_NEXTHOP
    }

    private NETLINK_ADD_MEMBERSHIP = 1

    getter? closed : Bool = false
    # Changes the kernel dropped because they were not read fast enough
    # (the socket buffer overflowed); re-read the tables after this grows.
    getter overflows : Int32 = 0
    @io : IO::FileDescriptor
    @names = {} of UInt32 => String
    @pending = Deque(Change).new

    # :nodoc:
    def initialize(topics : Enumerable(Symbol))
      groups = topics.flat_map do |topic|
        GROUPS[topic]? || raise InvalidError.new("monitor", "unknown topic #{topic.inspect} (#{GROUPS.keys.join(", ")})")
      end
      @io = Monitor.open_socket(groups.uniq)
      @names = Net.interface_names
    end

    # :nodoc:
    def self.open_socket(groups : Array(Int32)) : IO::FileDescriptor
      {% if flag?(:freebsd) %}
        fd = LibNetlink.socket(FreeBSD::Netlink::AF_NETLINK, FreeBSD::Netlink::SOCK_RAW | FreeBSD::Netlink::SOCK_CLOEXEC, FreeBSD::Netlink::NETLINK_ROUTE)
        raise Error.from_errno("socket(AF_NETLINK)", Errno.value) if fd < 0
        groups.each do |group|
          value = group
          if LibNetlink.setsockopt(fd, FreeBSD::Netlink::SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, pointerof(value).as(Void*), sizeof(Int32)) != 0
            errno = Errno.value
            LibC.close(fd)
            raise Error.from_errno("NETLINK_ADD_MEMBERSHIP", errno)
          end
        end
        Socket.set_blocking(fd, false)
        IO::FileDescriptor.new(fd)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The next change, waiting up to `timeout` (forever when nil); nil on
    # timeout or when the monitor is closed.
    def receive(timeout : Time::Span? = nil) : Change?
      until @closed
        if change = @pending.shift?
          return change
        end
        @io.read_timeout = timeout
        buffer = Bytes.new(64 * 1024)
        begin
          received = @io.read(buffer)
        rescue IO::TimeoutError
          return
        rescue ex : IO::Error
          return if @closed
          if ex.os_error == Errno::ENOBUFS
            @overflows += 1
            next
          end
          raise Error.from_errno("netlink recv", ex.os_error.as?(Errno) || Errno::EIO)
        end
        return if received == 0
        parse(buffer[0, received])
      end
    end

    # Yields every change until the monitor is closed.
    def each(& : Change ->) : Nil
      while change = receive
        yield change
      end
    end

    # Stops the monitor; a `receive` waiting in another fiber returns nil.
    def close : Nil
      return if @closed
      @closed = true
      @io.close
    end

    private def parse(chunk : Bytes) : Nil
      offset = 0
      while offset + FreeBSD::Netlink::HEADER <= chunk.size
        length = IO::ByteFormat::SystemEndian.decode(UInt32, chunk[offset, 4]).to_i
        type = IO::ByteFormat::SystemEndian.decode(UInt16, chunk[offset + 4, 2])
        break if length < FreeBSD::Netlink::HEADER || offset + length > chunk.size
        body = chunk[offset + FreeBSD::Netlink::HEADER, length - FreeBSD::Netlink::HEADER]
        offset += FreeBSD::Netlink.align(length)
        refresh_names(body, type)
        change = case type
                 when RT::RTM_NEWROUTE, RT::RTM_DELROUTE
                   Route.from_message(body, @names).try { |route| Change.new(type == RT::RTM_NEWROUTE, route) }
                 when ND::RTM_NEWNEIGH, ND::RTM_DELNEIGH
                   Neighbor.from_message(body, @names).try { |entry| Change.new(type == ND::RTM_NEWNEIGH, entry) }
                 when NH::RTM_NEWNEXTHOP, NH::RTM_DELNEXTHOP
                   Change.new(type == NH::RTM_NEWNEXTHOP, NexthopObject.from_message(body, @names)) if body.size >= NH::NHMSG_SIZE
                 end
        @pending << change if change
      end
    end

    # Interfaces come and go; look the names up again for an unknown index.
    private def refresh_names(body : Bytes, type : UInt16) : Nil
      index = case type
              when ND::RTM_NEWNEIGH, ND::RTM_DELNEIGH
                IO::ByteFormat::SystemEndian.decode(Int32, body[4, 4]).to_u32! if body.size >= ND::NDMSG_SIZE
              end
      @names = Net.interface_names if index && index != 0 && !@names.has_key?(index)
    end

    def finalize
      close
    end
  end

  # Opens a `Monitor` for `topics`: `:routes` (or `:inet_routes`,
  # `:inet6_routes`), `:neighbors`, `:nexthops`.
  def self.monitor(*topics : Symbol) : Monitor
    Monitor.new(topics.empty? ? {:routes} : topics)
  end

  # Yields every change of `topics` until the block breaks or the monitor
  # is closed, then closes it.
  def self.monitor(*topics : Symbol, & : Change, Monitor ->) : Nil
    monitor = Monitor.new(topics.empty? ? {:routes} : topics)
    begin
      monitor.each { |change| yield change, monitor }
    ensure
      monitor.close
    end
  end

  # :nodoc:
  def self.interface_names : Hash(UInt32, String)
    interfaces.to_h { |iface| {iface.index, iface.name} }
  rescue Error
    {} of UInt32 => String
  end
end
