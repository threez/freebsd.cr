require "./trail/reader"

lib LibBsm
  # <bsm/audit.h>
  struct AuMask
    success : UInt32
    failure : UInt32
  end

  # <security/audit/audit_ioctl.h>
  struct AuditpipePreselect
    auid : UInt32
    mask : AuMask
  end

  fun ioctl(fd : Int32, request : LibC::ULong, ...) : Int32
end

module FreeBSD::Audit
  # A live stream of audit records from auditpipe(4) (`/dev/auditpipe`):
  # every reader gets its own copy of the records the kernel commits, with
  # its own selection of classes (preselection). Needs root, and auditing
  # enabled (auditd(8) running).
  #
  # ```
  # FreeBSD::Audit::Pipe.open(classes: "ex,lo") do |pipe|
  #   pipe.each { |record| puts record.to_line }
  # end
  # ```
  #
  # Records are read in the calling fiber; the descriptor is non-blocking,
  # so other fibers keep running while it waits.
  class Pipe
    DEVICE = "/dev/auditpipe"

    PRESELECT_MODE_TRAIL = 1
    PRESELECT_MODE_LOCAL = 2

    # :nodoc:
    module IOC
      private IOC_OUT  = 0x40000000_u64
      private IOC_IN   = 0x80000000_u64
      private IOC_VOID = 0x20000000_u64

      def self.ior(n : Int, size : Int) : UInt64
        IOC_OUT | ((size.to_u64 & 0x1fff) << 16) | ('A'.ord.to_u64 << 8) | n.to_u64
      end

      def self.iow(n : Int, size : Int) : UInt64
        IOC_IN | ((size.to_u64 & 0x1fff) << 16) | ('A'.ord.to_u64 << 8) | n.to_u64
      end

      def self.io(n : Int) : UInt64
        IOC_VOID | ('A'.ord.to_u64 << 8) | n.to_u64
      end

      GET_QLEN              = ior(1, 4)
      GET_QLIMIT            = ior(2, 4)
      SET_QLIMIT            = iow(3, 4)
      GET_QLIMIT_MIN        = ior(4, 4)
      GET_QLIMIT_MAX        = ior(5, 4)
      GET_PRESELECT_FLAGS   = ior(6, sizeof(LibBsm::AuMask))
      SET_PRESELECT_FLAGS   = iow(7, sizeof(LibBsm::AuMask))
      GET_PRESELECT_NAFLAGS = ior(8, sizeof(LibBsm::AuMask))
      SET_PRESELECT_NAFLAGS = iow(9, sizeof(LibBsm::AuMask))
      SET_PRESELECT_AUID    = iow(11, sizeof(LibBsm::AuditpipePreselect))
      DELETE_PRESELECT_AUID = iow(12, 4)
      FLUSH_PRESELECT_AUID  = io(13)
      GET_PRESELECT_MODE    = ior(14, 4)
      SET_PRESELECT_MODE    = iow(15, 4)
      FLUSH                 = io(16)
      GET_MAXAUDITDATA      = ior(17, 4)
      GET_INSERTS           = ior(100, 8)
      GET_READS             = ior(101, 8)
      GET_DROPS             = ior(102, 8)
      GET_TRUNCATES         = ior(103, 8)
    end

    # Counters of the pipe: records queued, read, dropped (queue full) and
    # truncated.
    record Stats, inserts : UInt64, reads : UInt64, drops : UInt64, truncates : UInt64

    @file : File

    def file : File
      @file
    end

    @reader : Trail::Reader

    # Opens auditpipe(4). With `classes` (audit_control(5) flags such as
    # `"ex,lo"` or `"+fw,-fr"`) the pipe selects its own records
    # (`#preselect`), for processes in an audit session and, unless
    # `non_attributable` says otherwise, for those without one (auid -1:
    # daemons and anything not started through a login). Without either,
    # it receives what the global trail records. Raises `PermissionError`
    # when not root.
    def self.open(path : String = DEVICE, *, classes : String | Array(String)? = nil,
                  non_attributable : String | Array(String)? = nil) : Pipe
      pipe = new(path)
      begin
        pipe.preselect(classes || "", non_attributable || classes || "") if classes || non_attributable
      rescue ex
        pipe.close
        raise ex
      end
      pipe
    end

    def self.open(path : String = DEVICE, *, classes : String | Array(String)? = nil,
                  non_attributable : String | Array(String)? = nil, & : Pipe -> T) : T forall T
      pipe = open(path, classes: classes, non_attributable: non_attributable)
      begin
        yield pipe
      ensure
        pipe.close
      end
    end

    def initialize(path : String = DEVICE)
      {% unless flag?(:freebsd) || flag?(:dragonfly) %}
        raise UnsupportedPlatformError.new
      {% end %}
      file = Pipe.open_device(path)
      @file = file
      @reader = Trail::Reader.new(file)
    end

    # :nodoc:
    def self.open_device(path : String) : File
      File.new(path, "r") # a character device: the event loop makes it non-blocking
    rescue ex : File::AccessDeniedError
      raise PermissionError.new("open #{path}: #{ex.message}", Errno::EACCES)
    rescue File::NotFoundError
      raise SystemError.new("open #{path}: no auditpipe(4) device (kernel without options AUDIT?)", Errno::ENOENT)
    end

    # Selects records by class for this pipe only (preselection mode
    # local): `classes` for processes with an audit user (auid set at
    # login), `non_attributable` for those without one (auid -1, e.g.
    # daemons started at boot; defaults to `classes`). Flags as in
    # audit_control(5): `"lo,ex"`, `"+fw"` (success), `"-fr"` (failure).
    def preselect(classes : String | Enumerable(String) = "", non_attributable : String | Enumerable(String) = classes) : Nil
      success, failure = FreeBSD::Audit.class_mask(classes)
      mask = LibBsm::AuMask.new(success: success, failure: failure)
      ioctl("AUDITPIPE_SET_PRESELECT_FLAGS", IOC::SET_PRESELECT_FLAGS, pointerof(mask))
      success, failure = FreeBSD::Audit.class_mask(non_attributable)
      namask = LibBsm::AuMask.new(success: success, failure: failure)
      ioctl("AUDITPIPE_SET_PRESELECT_NAFLAGS", IOC::SET_PRESELECT_NAFLAGS, pointerof(namask))
      self.mode = PRESELECT_MODE_LOCAL
    end

    # Selects classes for one audit user (overrides `#preselect` for that
    # auid). Implies local preselection.
    def preselect_auid(auid : Int, classes : String | Enumerable(String)) : Nil
      success, failure = FreeBSD::Audit.class_mask(classes)
      entry = LibBsm::AuditpipePreselect.new(auid: auid.to_u32!, mask: LibBsm::AuMask.new(success: success, failure: failure))
      ioctl("AUDITPIPE_SET_PRESELECT_AUID", IOC::SET_PRESELECT_AUID, pointerof(entry))
      self.mode = PRESELECT_MODE_LOCAL
    end

    def remove_auid(auid : Int) : Nil
      value = auid.to_u32!
      ioctl("AUDITPIPE_DELETE_PRESELECT_AUID", IOC::DELETE_PRESELECT_AUID, pointerof(value))
    end

    # The selected classes for attributable events: `{success, failure}`
    # class names.
    def preselection : {Array(String), Array(String)}
      mask = LibBsm::AuMask.new
      ioctl("AUDITPIPE_GET_PRESELECT_FLAGS", IOC::GET_PRESELECT_FLAGS, pointerof(mask))
      {FreeBSD::Audit.class_names(mask.success), FreeBSD::Audit.class_names(mask.failure)}
    end

    # `PRESELECT_MODE_TRAIL` (what the global trail records) or
    # `PRESELECT_MODE_LOCAL` (this pipe's own selection).
    def mode : Int32
      get_u32("AUDITPIPE_GET_PRESELECT_MODE", IOC::GET_PRESELECT_MODE).to_i32
    end

    def mode=(value : Int32) : Int32
      mode = value
      ioctl("AUDITPIPE_SET_PRESELECT_MODE", IOC::SET_PRESELECT_MODE, pointerof(mode))
      value
    end

    # Records waiting to be read.
    def queue_length : UInt32
      get_u32("AUDITPIPE_GET_QLEN", IOC::GET_QLEN)
    end

    # How many records may queue before new ones are dropped.
    def queue_limit : UInt32
      get_u32("AUDITPIPE_GET_QLIMIT", IOC::GET_QLIMIT)
    end

    def queue_limit=(value : Int) : Int
      limit = value.to_u32
      ioctl("AUDITPIPE_SET_QLIMIT", IOC::SET_QLIMIT, pointerof(limit))
      value
    end

    # The allowed range for `queue_limit=`.
    def queue_limit_range : Range(UInt32, UInt32)
      get_u32("AUDITPIPE_GET_QLIMIT_MIN", IOC::GET_QLIMIT_MIN)..get_u32("AUDITPIPE_GET_QLIMIT_MAX", IOC::GET_QLIMIT_MAX)
    end

    # Discards queued records.
    def flush : Nil
      ioctl("AUDITPIPE_FLUSH", IOC::FLUSH, Pointer(Void).null)
    end

    def stats : Stats
      Stats.new(get_u64("AUDITPIPE_GET_INSERTS", IOC::GET_INSERTS), get_u64("AUDITPIPE_GET_READS", IOC::GET_READS),
        get_u64("AUDITPIPE_GET_DROPS", IOC::GET_DROPS), get_u64("AUDITPIPE_GET_TRUNCATES", IOC::GET_TRUNCATES))
    end

    # Waits for the next record (in this fiber).
    def read : Trail::Record
      @reader.next_record || raise SystemError.new("auditpipe closed")
    end

    # Yields records as they arrive, until the pipe is closed or the block
    # breaks.
    def each(filter : Trail::Filter? = nil, & : Trail::Record ->) : Nil
      loop do
        record = begin
          read
        rescue ex : IO::Error
          break if closed?
          raise ex
        end
        yield record if filter.nil? || filter.matches?(record)
      end
    end

    def closed? : Bool
      @file.closed?
    end

    def close : Nil
      @file.close unless @file.closed?
    end

    private def get_u32(op : String, request : UInt64) : UInt32
      value = 0_u32
      ioctl(op, request, pointerof(value))
      value
    end

    private def get_u64(op : String, request : UInt64) : UInt64
      value = 0_u64
      ioctl(op, request, pointerof(value))
      value
    end

    private def ioctl(op : String, request : UInt64, arg : Pointer) : Nil
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        loop do
          break if LibBsm.ioctl(@file.fd, request, arg.as(Void*)) == 0
          next if Errno.value.eintr?
          raise Error.from_errno(op)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end
  end
end
