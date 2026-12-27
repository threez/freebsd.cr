{% if flag?(:freebsd) || flag?(:dragonfly) %}
  require "c/sysctl"
{% end %}

module FreeBSD::Capsicum
  # One open file descriptor of the current process, as reported by
  # `Capsicum.open_descriptors`.
  struct Descriptor
    # Kind of object behind the descriptor (`:vnode`, `:socket`, `:pipe`,
    # `:fifo`, `:kqueue`, `:procdesc`, `:pts`, `:shm`, `:dev`, ... or
    # `:unknown`).
    getter fd : Int32
    getter type : Symbol
    # Path from the kernel (`fcntl(F_KINFO)`); nil for objects without one
    # (sockets, pipes, kqueues) or when the kernel does not report it.
    getter path : String?
    # True when `FD_CLOEXEC` is set.
    getter? cloexec : Bool
    getter dev : UInt64
    getter ino : UInt64

    def initialize(@fd, @type, @path, @cloexec, @dev, @ino)
    end

    # True when *other* is the same object behind the same number (same
    # fd, type, device and inode): guards against a reused fd number.
    def same?(other : Descriptor) : Bool
      @fd == other.fd && @type == other.type && @dev == other.dev && @ino == other.ino
    end

    def to_s(io : IO) : Nil
      io << "fd " << @fd << " " << @type
      io << " " << @path if @path
      io << (@cloexec ? " cloexec" : " inheritable")
    end
  end

  # Descriptors never touched by `close_inherited` (stdin, stdout, stderr).
  STDIO_FDS = 3

  {% if flag?(:freebsd) || flag?(:dragonfly) %}
    private F_GETFD_CMD  =    1
    private F_KINFO_CMD  =   22
    private KINFO_SIZE   = 1392
    private KINFO_PATH   =  368
    private FD_CLOEXEC_  =    1
    private SC_OPEN_MAX_ =    5

    private def self.kinfo_type_name(type : Int32) : Symbol
      case type
      when  1 then :vnode
      when  2 then :socket
      when  3 then :pipe
      when  4 then :fifo
      when  5 then :kqueue
      when  6 then :crypto
      when  7 then :mqueue
      when  8 then :shm
      when  9 then :sem
      when 10 then :pts
      when 11 then :procdesc
      when 12 then :dev
      when 13 then :eventfd
      when 14 then :timerfd
      else         :unknown
      end
    end

    private def self.stat_type_name(mode : UInt32) : Symbol
      case mode & 0o170000
      when 0o100000, 0o040000 then :vnode
      when 0o140000           then :socket
      when 0o010000           then :fifo
      when 0o020000, 0o060000 then :dev
      else                         :unknown
      end
    end

    # Number of open descriptors (sysctl `kern.proc.nfds`, allowed in
    # capability mode), or nil. FreeBSD has no `F_MAXFD`, and the descriptor
    # limit says nothing about those opened before it was lowered.
    private def self.fd_count : Int32?
      mib = StaticArray[1, 14, 43, 0] # CTL_KERN, KERN_PROC, KERN_PROC_NFDS, own process
      count = 0
      size = LibC::SizeT.new(sizeof(Int32))
      count if LibC.sysctl(mib.to_unsafe, 4, pointerof(count).as(Void*), pointerof(size), nil, 0) == 0
    end
  {% end %}

  # Enumerates the open file descriptors of the process (fd 0 up to the
  # highest in use): number, object type, path where the kernel reports one,
  # the close-on-exec flag and device/inode. Read-only; safe before or after
  # `cap_enter`. Use it to audit what a process inherited before sandboxing
  # (see `close_inherited`).
  def self.open_descriptors : Array(Descriptor)
    result = [] of Descriptor
    {% if flag?(:freebsd) || flag?(:dragonfly) %}
      count = fd_count
      top = (1 << 20) - 1
      top = Math.min(LibC.sysconf(SC_OPEN_MAX_).to_i64 - 1, top.to_i64).to_i32 unless count
      buf = Bytes.new(KINFO_SIZE)
      (0..top).each do |fd|
        break if count && result.size >= count
        flags = LibC.fcntl(fd, F_GETFD_CMD)
        next if flags < 0
        stat = uninitialized LibC::Stat
        have_stat = LibC.fstat(fd, pointerof(stat)) == 0
        buf.fill(0_u8)
        buf.to_unsafe.as(Int32*).value = KINFO_SIZE
        type = :unknown
        path = nil
        if LibC.fcntl(fd, F_KINFO_CMD, buf.to_unsafe) == 0
          type = kinfo_type_name((buf.to_unsafe + 4).as(Int32*).value)
          bytes = buf[KINFO_PATH, 1024]
          len = bytes.index(0_u8) || bytes.size
          path = String.new(bytes[0, len]) if len > 0
        elsif have_stat
          type = stat_type_name(stat.st_mode.to_u32)
        end
        result << Descriptor.new(fd, type, path, (flags & FD_CLOEXEC_) != 0,
          have_stat ? stat.st_dev.to_u64 : 0_u64, have_stat ? stat.st_ino.to_u64 : 0_u64)
      end
    {% end %}
    result
  end

  @@inherited : Array(Descriptor)? = nil

  # Records the inheritable (non-close-on-exec) descriptors above stderr the
  # process holds *right now*. `Sandbox.define` calls it from a pre-runtime
  # `main_user_code` frame, so the list is what the parent handed to the
  # process, before the runtime or this library created anything.
  # `close_inherited(only: Capsicum.inherited_snapshot)` then closes exactly
  # those.
  def self.snapshot_inherited! : Nil
    @@inherited = open_descriptors.select { |desc| desc.fd >= STDIO_FDS && !desc.cloexec? }
  end

  # The list recorded by `snapshot_inherited!`, or nil when none was taken.
  def self.inherited_snapshot : Array(Descriptor)?
    @@inherited
  end

  # Closes descriptors the process inherited and returns their numbers.
  #
  # Rule: only descriptors **above stderr** that **lack `FD_CLOEXEC`** and are
  # **not in `keep`** are closed. Crystal creates every file, socket, pipe and
  # event-loop descriptor close-on-exec, so those are never touched; what is
  # left is what a parent process leaked (daemon wrappers, `3<file` shell
  # redirections) and what this library hands out without CLOEXEC on purpose
  # (Casper channels, helper sockets, pdfork process descriptors, privsep
  # sockets). Because of the last group a bare `close_inherited` would close
  # descriptors the sandbox still needs: list them in `keep`, or pass *only* so
  # that just a known set (typically `inherited_snapshot`) is considered; each
  # entry is matched on fd number, type, device and inode so a reused fd
  # number is never closed by mistake. stdin/stdout/stderr are never closed.
  def self.close_inherited(keep : Enumerable(Int32) = [] of Int32, only : Array(Descriptor)? = nil) : Array(Int32)
    closed = [] of Int32
    kept = keep.to_a
    open_descriptors.each do |desc|
      next if desc.fd < STDIO_FDS || desc.cloexec? || kept.includes?(desc.fd)
      next if only && !only.any?(&.same?(desc))
      closed << desc.fd if LibC.close(desc.fd) == 0
    end
    closed
  end
end
