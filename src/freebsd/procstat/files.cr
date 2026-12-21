module FreeBSD::Procstat
  # What a descriptor refers to (PS_FST_TYPE_*).
  enum FileType
    Vnode    =  1
    Fifo     =  2
    Socket   =  3
    Pipe     =  4
    Pts      =  5
    Kqueue   =  6
    Mqueue   =  8
    Shm      =  9
    Sem      = 10
    Unknown  = 11
    None     = 12
    Procdesc = 13
    Dev      = 14
    Eventfd  = 15
    Inotify  = 16
  end

  # How the process uses a file besides as a descriptor (PS_FST_UFLAG_*).
  @[Flags]
  enum FileUsage
    RootDirectory    = 0x01
    WorkingDirectory = 0x02
    JailDirectory    = 0x04
    Trace            = 0x08
    Text             = 0x10
    Mmap             = 0x20
    Tty              = 0x40
  end

  # Open flags of a descriptor (PS_FST_FFLAG_*).
  @[Flags]
  enum FileFlags
    Read     = 0x0001
    Write    = 0x0002
    Nonblock = 0x0004
    Append   = 0x0008
    Shlock   = 0x0010
    Exlock   = 0x0020
    Async    = 0x0040
    Sync     = 0x0080
    Nofollow = 0x0100
    Creat    = 0x0200
    Trunc    = 0x0400
    Excl     = 0x0800
    Direct   = 0x1000
    Exec     = 0x2000
    HasLock  = 0x4000
  end

  # A vnode's type (PS_FST_VTYPE_*).
  enum VnodeType
    None      =   1
    Regular   =   2
    Directory =   3
    Block     =   4
    Character =   5
    Link      =   6
    Socket    =   7
    Fifo      =   8
    Bad       =   9
    Unknown   = 255
  end

  # Details of a socket descriptor (`procstat -f`, `sockstat`): address
  # family, socket type and protocol numbers, and the domain's name
  # (`"internet"`, `"local"`).
  record SocketInfo,
    family : Int32,
    type : Int32,
    protocol : Int32,
    domain_name : String,
    local_address : ::Socket::Address?,
    peer_address : ::Socket::Address?,
    send_queue : UInt32,
    receive_queue : UInt32 do
    def unix? : Bool
      family == 1
    end

    def inet? : Bool
      family == 2 || family == 28
    end

    def stream? : Bool
      type == 1
    end

    def tcp? : Bool
      inet? && protocol == 6
    end

    def udp? : Bool
      inet? && protocol == 17
    end

    def datagram? : Bool
      type == 2
    end
  end

  # Details of a file, directory or device.
  record VnodeInfo,
    type : VnodeType,
    mode : UInt16,
    size : UInt64,
    file_id : UInt64,
    device : UInt64,
    mount_point : String?,
    device_name : String?

  # An open file of a process (`procstat -f`): a descriptor, or a file it
  # uses otherwise (working directory, root, text, a mapping). `fd` is nil
  # for the latter; see `usage`.
  record OpenFile,
    fd : Int32?,
    type : FileType,
    path : String?,
    flags : FileFlags,
    usage : FileUsage,
    offset : Int64,
    ref_count : Int32,
    rights : Capsicum::Capability::Rights?,
    socket : SocketInfo?,
    vnode : VnodeInfo?,
    tty : String? do
    def descriptor? : Bool
      !@fd.nil?
    end

    def socket? : Bool
      type.socket?
    end

    def readable? : Bool
      flags.read?
    end

    def writable? : Bool
      flags.write?
    end

    # procstat(1)'s name for the entry: the descriptor number, or `text`,
    # `cwd`, `root`, `jail`, `trace`, `mmap`, `ctty`.
    def label : String
      if fd = @fd
        return fd.to_s
      end
      {FileUsage::Text => "text", FileUsage::WorkingDirectory => "cwd", FileUsage::RootDirectory => "root",
       FileUsage::JailDirectory => "jail", FileUsage::Trace => "trace", FileUsage::Mmap => "mmap",
       FileUsage::Tty => "ctty"}.each { |flag, name| return name if usage.includes?(flag) }
      "-"
    end

    def to_s(io : IO) : Nil
      io << label << ' ' << type.to_s.downcase
      io << ' ' << path if path
    end
  end

  struct Process
    # Its open files and directories (`procstat -f`); `mmapped: true` adds
    # memory-mapped files.
    def files(*, mmapped : Bool = false) : Array(OpenFile)
      {% if flag?(:freebsd) %}
        with_kinfo("procstat_getfiles") do |handle, kinfo|
          head = LibProcstat.procstat_getfiles(handle, kinfo, mmapped ? 1 : 0)
          raise Procstat.failure("procstat_getfiles", pid) if head.null?
          begin
            files = [] of OpenFile
            entry = head.value.first
            until entry.null?
              files << Procstat.open_file(handle, entry)
              entry = entry.value.next
            end
            files
          ensure
            LibProcstat.procstat_freefiles(handle, head)
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The working directory (`procstat -f`'s `cwd`), if known.
    def cwd : String?
      files.find(&.usage.working_directory?).try(&.path)
    end

    # The root directory, when chrooted or jailed.
    def root_directory : String?
      files.find(&.usage.root_directory?).try(&.path)
    end
  end

  {% if flag?(:freebsd) %}
    # :nodoc:
    def self.open_file(handle : LibProcstat::Procstat, entry : LibProcstat::Filestat*) : OpenFile
      value = entry.value
      type = FileType.from_value?(value.type) || FileType::Unknown
      errbuf = Bytes.new(2048) # _POSIX2_LINE_MAX
      socket = nil
      vnode = nil
      tty = nil
      case type
      when .socket?
        sock = LibProcstat::Sockstat.new
        if LibProcstat.procstat_get_socket_info(handle, entry, pointerof(sock), errbuf.to_unsafe) == 0
          socket = SocketInfo.new(sock.dom_family, sock.type, sock.proto, c_string(sock.dname.to_slice),
            sockaddr(sock.sa_local.to_slice), sockaddr(sock.sa_peer.to_slice), sock.sendq, sock.recvq)
        end
      when .vnode?, .fifo?
        vn = LibProcstat::Vnstat.new
        if LibProcstat.procstat_get_vnode_info(handle, entry, pointerof(vn), errbuf.to_unsafe) == 0
          vnode = VnodeInfo.new(VnodeType.from_value?(vn.type) || VnodeType::Unknown, vn.mode, vn.size,
            vn.fileid, vn.dev, vn.mntdir.null? ? nil : String.new(vn.mntdir), c_string(vn.devname.to_slice).presence)
        end
      when .pts?
        pts = LibProcstat::Ptsstat.new
        if LibProcstat.procstat_get_pts_info(handle, entry, pointerof(pts), errbuf.to_unsafe) == 0
          tty = c_string(pts.devname.to_slice).presence
        end
      end
      rights = value.fd < 0 || value.cap_rights[0] == 0 ? nil : Capsicum::Capability::Rights.new(LibCapsicum::CapRights.new(cr_rights: value.cap_rights))
      OpenFile.new(value.fd < 0 ? nil : value.fd, type, value.path.null? ? nil : String.new(value.path),
        FileFlags.new(value.fflags), FileUsage.new(value.uflags), value.offset, value.ref_count, rights, socket, vnode, tty)
    end

    private def self.c_string(bytes : Bytes) : String
      String.new(bytes[0, bytes.index(0_u8) || bytes.size])
    end

    private def self.sockaddr(bytes : Bytes) : ::Socket::Address?
      length = bytes[0].to_i
      family = bytes[1].to_i
      return if family == 0
      length = bytes.size if length == 0 || length > bytes.size
      case family
      when 2, 28
        address = ::Socket::IPAddress.from(bytes.to_unsafe.as(LibC::Sockaddr*), length)
        # An unconnected socket's peer reads as *:* (0.0.0.0:0 / [::]:0).
        address.port == 0 && address.unspecified? ? nil : address
      when 1
        path = c_string(bytes[2, length - 2])
        path.empty? ? nil : ::Socket::UNIXAddress.new(path)
      end
    rescue ArgumentError
      nil
    end
  {% end %}

  # The kind of object backing a mapping (KVME_TYPE_*).
  enum MapType
    Default   =   1
    Vnode     =   2
    Swap      =   3
    Device    =   4
    Phys      =   5
    Dead      =   6
    Sg        =   7
    MgtDevice =   8
    Guard     =   9
    Unknown   = 255
  end

  @[Flags]
  enum Protection
    Read  = 1
    Write = 2
    Exec  = 4
  end

  # KVME_FLAG_*.
  @[Flags]
  enum MapFlags
    CopyOnWrite = 0x01
    NeedsCopy   = 0x02
    NoCoredump  = 0x04
    Superpage   = 0x08
    GrowsUp     = 0x10
    GrowsDown   = 0x20
    UserWired   = 0x40
  end

  # A mapping of a process's address space (`procstat -v`).
  record MapEntry,
    start : UInt64,
    end_address : UInt64,
    protection : Protection,
    type : MapType,
    flags : MapFlags,
    resident_pages : Int32,
    private_resident_pages : Int32,
    ref_count : Int32,
    shadow_count : Int32,
    offset : UInt64,
    path : String? do
    def size : UInt64
      end_address - start
    end

    def includes?(address : Int) : Bool
      start <= address.to_u64 < end_address
    end

    def to_s(io : IO) : Nil
      io << "0x" << start.to_s(16) << "-0x" << end_address.to_s(16) << ' '
      io << (protection.read? ? 'r' : '-') << (protection.write? ? 'w' : '-') << (protection.exec? ? 'x' : '-')
      io << ' ' << type.to_s.downcase
      io << ' ' << path if path
    end
  end

  struct Process
    # Its address space (`procstat -v`).
    def memory_map : Array(MapEntry)
      {% if flag?(:freebsd) %}
        with_kinfo("procstat_getvmmap") do |handle, kinfo|
          count = 0_u32
          list = LibProcstat.procstat_getvmmap(handle, kinfo, pointerof(count))
          raise Procstat.failure("procstat_getvmmap", pid) if list.null?
          begin
            # Records are `kve_structsize` bytes each; indexing them with a
            # compiled-in size on a kernel that differs would read past the
            # buffer, so refuse before touching any.
            if count > 0
              size = Record.new(Bytes.new(list.as(UInt8*), 4)).i32(0)
              unless size == KVE::SIZE
                raise SystemError.new("procstat_getvmmap", "unexpected kinfo_vmentry size #{size} (expected #{KVE::SIZE})")
              end
            end
            Array.new(count.to_i) do |index|
              entry = Record.new(Bytes.new(list + index * KVE::SIZE, KVE::SIZE))
              path = entry.string(KVE::PATH, KVE::SIZE - KVE::PATH)
              MapEntry.new(entry.u64(KVE::START), entry.u64(KVE::END),
                Protection.new(entry.i32(KVE::PROTECTION)), MapType.from_value?(entry.i32(KVE::TYPE)) || MapType::Unknown,
                MapFlags.new(entry.i32(KVE::FLAGS)), entry.i32(KVE::RESIDENT), entry.i32(KVE::PRIVATE_RESIDENT),
                entry.i32(KVE::REF_COUNT), entry.i32(KVE::SHADOW_COUNT), entry.u64(KVE::OFFSET), path.presence)
            end
          ensure
            LibProcstat.procstat_freevmmap(handle, list)
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end
  end
end
