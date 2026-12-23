# The few interface ioctls netlink does not cover (FreeBSD 15.1,
# <net/if.h>, <net/if_bridgevar.h>, <sys/sockio.h>); checked against the
# headers by spec/net/layout_spec.cr.
lib LibNet
  IFNAMSIZ = 16

  struct Ifreq
    name : UInt8[16]
    data : Void* # ifr_data (SIOCSIFNAME: the new name)
    pad : UInt8[8]
  end

  struct IfreqFlags
    name : UInt8[16]
    flags : Int16     # ifr_flags (low 16 bits)
    flagshigh : Int16 # ifr_flagshigh
    pad : UInt8[12]
  end

  struct IfreqJid
    name : UInt8[16]
    jid : Int32
    pad : UInt8[12]
  end

  struct Ifdrv
    name : UInt8[16]
    cmd : LibC::ULong
    len : LibC::SizeT
    data : Void*
  end

  struct Ifbreq
    ifsname : UInt8[16]
    ifsflags : UInt32
    stpflags : UInt32
    path_cost : UInt32
    portno : UInt8
    priority : UInt8
    proto : UInt8
    role : UInt8
    state : UInt8
    addrcnt : UInt32
    addrmax : UInt32
    addrexceeded : UInt32
    pvid : UInt16
    vlanproto : UInt16
    pad : UInt8[28]
  end

  # struct ifbif_vlan_req: a member and a 4096-bit VLAN set.
  struct IfbifVlanReq
    ifname : UInt8[16]
    op : UInt8
    set : UInt64[64]
  end

  struct Vlanreq
    parent : UInt8[16]
    tag : UInt16
    proto : UInt16
  end

  struct Ifbrparam
    value : UInt32 # union of uint32 / uint16 / uint8, all at offset 0
  end

  struct Ifbropreq
    holdcount : UInt8
    maxage : UInt8
    hellotime : UInt8
    fwddelay : UInt8
    protocol : UInt8
    priority : UInt16
    root_port : UInt16
    root_path_cost : UInt32
    bridgeid : UInt64
    designated_root : UInt64
    designated_bridge : UInt64
    last_tc_time : LibC::Timeval
  end

  struct Ifbifconf
    len : UInt32
    buf : Void*
  end

  # struct ifbareq: a bridge address cache entry.
  struct Ifbareq
    ifsname : UInt8[16]
    expire : UInt64
    flags : UInt8
    dst : UInt8[6]
    vlan : UInt16
  end

  # struct ifbaconf (the buffer union is a pointer).
  struct Ifbaconf
    len : UInt32
    buf : Void*
  end

  fun socket(domain : LibC::Int, type : LibC::Int, protocol : LibC::Int) : LibC::Int
  fun ioctl(fd : LibC::Int, request : LibC::ULong, ...) : LibC::Int
  fun inet_pton(af : LibC::Int, src : LibC::Char*, dst : Void*) : LibC::Int
  fun inet_ntop(af : LibC::Int, src : Void*, dst : LibC::Char*, size : UInt32) : LibC::Char*
end

module FreeBSD::Net
  # :nodoc:
  module IOC
    private IOC_IN    = 0x80000000_u64
    private IOC_INOUT = 0xc0000000_u64

    def self.iow(group : Char, n : Int, size : Int) : UInt64
      IOC_IN | ((size.to_u64 & 0x1fff) << 16) | (group.ord.to_u64 << 8) | n.to_u64
    end

    def self.iowr(group : Char, n : Int, size : Int) : UInt64
      IOC_INOUT | ((size.to_u64 & 0x1fff) << 16) | (group.ord.to_u64 << 8) | n.to_u64
    end

    SIOCSIFNAME  = iow('i', 40, sizeof(LibNet::Ifreq))
    SIOCSIFFLAGS = iow('i', 16, sizeof(LibNet::Ifreq))
    SIOCGIFFLAGS = iowr('i', 17, sizeof(LibNet::Ifreq))
    SIOCSIFVNET  = iowr('i', 90, sizeof(LibNet::Ifreq))
    SIOCSIFRVNET = iowr('i', 91, sizeof(LibNet::Ifreq))
    SIOCSDRVSPEC = iow('i', 123, sizeof(LibNet::Ifdrv))
    SIOCGETVLAN  = iowr('i', 58, sizeof(LibNet::Ifreq)) # SIOCGIFGENERIC
    SIOCGDRVSPEC = iowr('i', 123, sizeof(LibNet::Ifdrv))

    # if_bridge(4) driver commands
    BRDGADD     =  0
    BRDGDEL     =  1
    BRDGGIFFLGS =  2
    BRDGSIFFLGS =  3
    BRDGGIFS    =  6
    BRDGRTS     =  7
    BRDGSADDR   =  8
    BRDGDADDR   = 11
    BRDGFLUSH   = 12
    BRDGSCACHE  =  4
    BRDGGCACHE  =  5
    BRDGSTO     =  9
    BRDGGTO     = 10
    BRDGSPRI    = 14
    BRDGSHT     = 16
    BRDGSFD     = 18
    BRDGSMA     = 20
    BRDGSIFPRIO = 21
    BRDGSIFCOST = 22
    BRDGPARAM   = 25
    BRDGSPROTO  = 28
    BRDGSTXHC   = 29
    BRDGSIFAMAX = 30
    # VLAN filtering (FreeBSD 15)
    BRDGSIFPVID      = 31
    BRDGSIFVLANSET   = 32
    BRDGGIFVLANSET   = 33
    BRDGGFLAGS       = 34
    BRDGSFLAGS       = 35
    BRDGGDEFPVID     = 36
    BRDGSDEFPVID     = 37
    BRDGSIFVLANPROTO = 38
  end

  # :nodoc:
  # Runs an ioctl on a datagram socket, as ifconfig(8) does.
  def self.ioctl(op : String, request : UInt64, arg : Pointer, subject : String? = nil) : Nil
    {% if flag?(:freebsd) %}
      # Inside `Vnet#use`, the socket opened in the jail's vnet.
      scoped = Vnet.current.try(&.socket_fd)
      fd = scoped || LibNet.socket(AF_INET, 2, 0) # SOCK_DGRAM
      fd = LibNet.socket(1, 2, 0) if fd < 0       # AF_LOCAL
      raise Error.from_errno("socket") if fd < 0
      begin
        loop do
          break if LibNet.ioctl(fd, request, arg) == 0
          next if Errno.value.eintr?
          raise Error.from_errno(op, Errno.value, subject)
        end
      ensure
        LibC.close(fd) unless scoped
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # :nodoc:
  def self.copy_name(target : UInt8*, value : String, what : String = "interface name") : Nil
    if value.empty? || value.bytesize >= LibNet::IFNAMSIZ || value.includes?('\0')
      raise InvalidError.new("name", "invalid #{what} #{value.inspect} (1..#{LibNet::IFNAMSIZ - 1} bytes)")
    end
    target.clear(LibNet::IFNAMSIZ)
    target.copy_from(value.to_unsafe, value.bytesize)
  end

  # :nodoc:
  def self.read_name(chars : UInt8*) : String
    length = 0
    while length < LibNet::IFNAMSIZ && chars[length] != 0
      length += 1
    end
    String.new(chars, length)
  end
end
