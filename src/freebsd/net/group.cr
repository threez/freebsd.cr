lib LibNet
  # struct ifgroupreq (<net/if.h>): the interface (or, for SIOCGIFGMEMB,
  # the group) name, a buffer length and a union of a group name and a
  # pointer to an array of `ifg_req` (16-byte names).
  struct Ifgroupreq
    name : UInt8[16]
    len : UInt32
    pad : UInt32
    group : UInt8[16] # ifgr_group, or ifgr_groups (a pointer) at offset 0
  end
end

module FreeBSD::Net
  # :nodoc:
  module IOC
    SIOCAIFGROUP = iow('i', 135, sizeof(LibNet::Ifgroupreq))
    SIOCGIFGROUP = iowr('i', 136, sizeof(LibNet::Ifgroupreq))
    SIOCDIFGROUP = iow('i', 137, sizeof(LibNet::Ifgroupreq))
    SIOCGIFGMEMB = iowr('i', 138, sizeof(LibNet::Ifgroupreq))
  end

  # Interface groups: named sets of interfaces that pf(4) rules and
  # ifconfig(8) address as one (`pass in on dmz`, `ifconfig -g dmz`). Every
  # interface is in the group `all` and in one named after its driver
  # (`vxlan`, `epair`, `lo`, …); the groups here are the ones you add.
  module Group
    MAX_NAME = LibNet::IFNAMSIZ - 1

    # Checks a group name like the kernel does: it must not end in a digit
    # (that would look like an interface name).
    def self.check(name : String) : String
      if name.empty? || name.bytesize > MAX_NAME || name.includes?('\0')
        raise InvalidError.new("group", "invalid group name #{name.inspect} (1..#{MAX_NAME} bytes)")
      end
      if name[-1].ascii_number?
        raise InvalidError.new("group", "invalid group name #{name.inspect} (must not end in a digit)")
      end
      name
    end

    # :nodoc:
    def self.request(interface : String, group : String? = nil) : LibNet::Ifgroupreq
      request = LibNet::Ifgroupreq.new
      Net.copy_name(request.name.to_unsafe, interface, "interface or group name")
      if group
        Net.copy_name(request.group.to_unsafe, group, "group name")
      end
      request
    end

    # :nodoc:
    # The names in a buffer of `ifg_req` entries.
    def self.names(buffer : Bytes) : Array(String)
      Array(String).new(buffer.size // LibNet::IFNAMSIZ) do |index|
        Net.read_name(buffer.to_unsafe + index * LibNet::IFNAMSIZ)
      end
    end

    # :nodoc:
    # Asks for the length, then for the entries (the second call fails with
    # EINVAL when the list grew in between, so it starts again).
    def self.list(op : String, ioctl : UInt64, name : String) : Array(String)
      {% if flag?(:freebsd) %}
        4.times do
          request = request(name)
          Net.ioctl(op, ioctl, pointerof(request), name)
          return [] of String if request.len == 0
          buffer = Bytes.new(request.len)
          (pointerof(request).as(UInt8*) + offsetof(LibNet::Ifgroupreq, @group)).as(Void**).value = buffer.to_unsafe.as(Void*)
          begin
            Net.ioctl(op, ioctl, pointerof(request), name)
          rescue InvalidError
            next
          end
          return names(buffer)
        end
        raise SystemError.new(op, "#{op}: #{name}: the list keeps changing")
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end
  end

  class Interface
    # The groups this interface belongs to (`ifconfig name groups`),
    # including `all` and the one named after the driver.
    def groups : Array(String)
      Group.list("SIOCGIFGROUP", IOC::SIOCGIFGROUP, @name)
    end

    def in_group?(group : String) : Bool
      groups.includes?(group)
    end

    # Adds the interface to a group (`ifconfig name group dmz`); the group
    # is created with its first member. Needs root.
    def add_group(group : String) : self
      group_ioctl("SIOCAIFGROUP", IOC::SIOCAIFGROUP, Group.check(group))
    end

    # Takes the interface out of a group (`ifconfig name -group dmz`). The
    # group disappears with its last member. Raises `NotFoundError` when
    # the interface is not in it.
    def remove_group(group : String) : self
      group_ioctl("SIOCDIFGROUP", IOC::SIOCDIFGROUP, Group.check(group))
    end

    private def group_ioctl(op : String, request : UInt64, group : String) : self
      data = Group.request(@name, group)
      Net.ioctl(op, request, pointerof(data), "#{@name} #{group}")
      self
    end
  end

  # The interfaces in `group` (`ifconfig -g dmz`, or `-l`), in the order
  # they joined. Raises `NotFoundError` when there is no such group.
  def self.group_members(group : String) : Array(String)
    Group.list("SIOCGIFGMEMB", IOC::SIOCGIFGMEMB, group)
  end

  # The interfaces in `group` as `Interface` objects.
  def self.group_interfaces(group : String) : Array(Interface)
    names = group_members(group)
    interfaces.select { |iface| names.includes?(iface.name) }
  end

  # Every group that has members (`all` and the drivers' groups included),
  # sorted. There is no ioctl that lists groups, so this asks each
  # interface.
  def self.groups : Array(String)
    interfaces.flat_map(&.groups).uniq!.sort!
  end

  # True when the group exists (has members).
  def self.group?(group : String) : Bool
    group_members(group)
    true
  rescue NotFoundError
    false
  end
end
