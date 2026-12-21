module FreeBSD::Procstat
  # What `getrusage(2)` reports, for a process or its reaped children.
  record Rusage,
    user_time : Time::Span,
    system_time : Time::Span,
    max_rss : Int64, # KiB
    minor_faults : Int64,
    major_faults : Int64,
    swaps : Int64,
    blocks_in : Int64,
    blocks_out : Int64,
    messages_sent : Int64,
    messages_received : Int64,
    signals : Int64,
    voluntary_switches : Int64,
    involuntary_switches : Int64 do
    # :nodoc:
    def self.from(record : Record, offset : Int) : Rusage
      long = ->(index : Int32) { record.i64(offset + 32 + index * 8) }
      new(record.timeval(offset), record.timeval(offset + 16), long.call(0),
        long.call(4), long.call(5), long.call(6), long.call(7), long.call(8),
        long.call(9), long.call(10), long.call(11), long.call(12), long.call(13))
    end

    # User plus system time.
    def cpu_time : Time::Span
      user_time + system_time
    end
  end

  # The scheduler state (`ps -o state`, first letter).
  enum State : UInt8
    Unknown  = 0
    Idle     = 1 # being created (I)
    Running  = 2 # R
    Sleeping = 3 # S
    Stopped  = 4 # T
    Zombie   = 5 # Z
    Waiting  = 6 # waiting for an interrupt (W)
    Locked   = 7 # blocked on a lock (L)
  end

  # A thread of a process (`procstat -t`).
  record Thread,
    tid : Int32,
    name : String,
    state : State,
    wait_message : String?,
    cpu : Int32?,
    priority : Int32,
    runtime : Time::Span,
    cpu_percent : Float64

  # A process as the kernel reports it (`ps`, `procstat`): a snapshot taken
  # when it was listed. The detail methods (`#files`, `#memory_map`,
  # `#arguments`, …) ask the kernel again; they raise `NotFoundError` once
  # the process is gone and `PermissionError` for other users' processes
  # without root.
  struct Process
    private NODEV       = UInt64::MAX
    private NOCPU       =                   0xff
    private FSCALE      =                 2048.0
    private RLIM_INF    = 0x7fffffffffffffff_u64
    private ARGS_LENGTH = LibC::SizeT.new(0) # no limit

    # :nodoc:
    getter record : Record

    def initialize(@record : Record)
    end

    def pid : Int32
      @record.i32(KP::PID)
    end

    def ppid : Int32
      @record.i32(KP::PPID)
    end

    def pgid : Int32
      @record.i32(KP::PGID)
    end

    # The session id.
    def sid : Int32
      @record.i32(KP::SID)
    end

    # The effective user id.
    def uid : UInt32
      @record.u32(KP::UID)
    end

    def ruid : UInt32
      @record.u32(KP::RUID)
    end

    def svuid : UInt32
      @record.u32(KP::SVUID)
    end

    # The real group id.
    def gid : UInt32
      @record.u32(KP::RGID)
    end

    def svgid : UInt32
      @record.u32(KP::SVGID)
    end

    # Supplementary groups (up to 16; `#all_groups` reads the full list).
    def groups : Array(UInt32)
      count = Math.min(@record.i32(KP::NGROUPS), KP::NGROUPS_MAX)
      Array.new(count) { |index| @record.u32(KP::GROUPS + index * 4) }
    end

    # The id of the jail it runs in (0 for the host).
    def jid : Int32
      @record.i32(KP::JID)
    end

    def jailed? : Bool
      jid != 0
    end

    # The command name (`comm`, at most 19 characters).
    def command : String
      @record.string(KP::COMM, KP::COMMLEN + 1)
    end

    def login : String
      @record.string(KP::LOGIN, KP::LOGNAMELEN + 1)
    end

    # The ABI it runs under (`"FreeBSD ELF64"`, `"Linux ELF64"`, …).
    def emulation : String
      @record.string(KP::EMUL, KP::EMULNAMELEN + 1)
    end

    def state : State
      State.from_value?(@record.u8(KP::STAT)) || State::Unknown
    end

    def zombie? : Bool
      state.zombie?
    end

    # What it sleeps on (`wchan` in ps), when sleeping.
    def wait_message : String?
      text = @record.string(KP::WMESG, KP::WMESGLEN + 1)
      text.empty? ? nil : text
    end

    def nice : Int8
      @record.u8(KP::NICE).to_i8!
    end

    # The scheduling priority level (`pri`).
    def priority : Int32
      @record.u8(KP::PRI + 1).to_i32
    end

    # P_* flags (<sys/proc.h>).
    def flags : Int64
      @record.i64(KP::FLAG)
    end

    # True for kernel processes (P_SYSTEM).
    def system? : Bool
      flags & 0x200 != 0
    end

    def thread_count : Int32
      @record.i32(KP::NUMTHREADS)
    end

    # The virtual size in bytes (`vsz`).
    def virtual_size : UInt64
      @record.u64(KP::VSIZE)
    end

    # The resident set in bytes (`rss`).
    def resident_size : UInt64
      @record.u64(KP::RSSIZE) * Procstat.page_size
    end

    # Text, data and stack sizes in bytes.
    def text_size : UInt64
      @record.u64(KP::TSIZE) * Procstat.page_size
    end

    def data_size : UInt64
      @record.u64(KP::DSIZE) * Procstat.page_size
    end

    def stack_size : UInt64
      @record.u64(KP::SSIZE) * Procstat.page_size
    end

    # The decayed CPU usage (`%cpu`).
    def cpu_percent : Float64
      @record.u32(KP::PCTCPU) * 100.0 / FSCALE
    end

    # CPU time used (`time`).
    def runtime : Time::Span
      @record.u64(KP::RUNTIME).to_i64.microseconds
    end

    def started_at : Time
      Time::UNIX_EPOCH + @record.timeval(KP::START)
    end

    # The CPU it last ran on.
    def cpu : Int32?
      value = @record.i32(KP::LASTCPU)
      value < 0 || value == NOCPU ? nil : value
    end

    # Its routing table (setfib).
    def fib : Int32
      @record.i32(KP::FIBNUM)
    end

    # The controlling terminal (`"pts/0"`), if any.
    def tty : String?
      dev = @record.u64(KP::TDEV)
      return if dev == NODEV
      {% if flag?(:freebsd) %}
        name = LibProcstat.devname(dev, 0o020000_u16) # S_IFCHR
        name.null? ? nil : String.new(name)
      {% end %}
    end

    # Its own resource usage (`procstat -r`).
    def rusage : Rusage
      Rusage.from(@record, KP::RUSAGE)
    end

    # The usage of its reaped children.
    def children_rusage : Rusage
      Rusage.from(@record, KP::RUSAGE_CH)
    end

    # A fresh snapshot.
    def reload : Process
      Procstat.process(pid)
    end

    # True while the process exists.
    def alive? : Bool
      !Procstat.process?(pid).nil?
    end

    # Its threads (`procstat -t`).
    def threads : Array(Thread)
      Procstat.query(Sysctl::KERN_PROC_PID | Sysctl::INC_THREAD, pid, "pid #{pid}").map do |entry|
        name = entry.string(KP::TDNAME, KP::TDNAMLEN + 1) + entry.string(KP::MORETDNAME, KP::MAXCOMLEN - KP::TDNAMLEN + 1)
        process = Process.new(entry)
        Thread.new(entry.i32(KP::TID), name, process.state, process.wait_message, process.cpu,
          process.priority, process.runtime, process.cpu_percent)
      end
    end

    # The command line (`procstat -c`).
    def arguments : Array(String)
      strings("procstat_getargv") { |handle, kinfo| LibProcstat.procstat_getargv(handle, kinfo, ARGS_LENGTH) }
    end

    # The environment (`procstat -e`) as written at exec time.
    def environment : Hash(String, String)
      strings("procstat_getenvv") { |handle, kinfo| LibProcstat.procstat_getenvv(handle, kinfo, ARGS_LENGTH) }.to_h do |entry|
        key, _, value = entry.partition('=')
        {key, value}
      end
    end

    # The executable's path (`procstat -b`), if the kernel still knows it.
    def executable : String?
      {% if flag?(:freebsd) %}
        buffer = Bytes.new(1024)
        result = with_kinfo("procstat_getpathname") { |handle, kinfo| LibProcstat.procstat_getpathname(handle, kinfo, buffer.to_unsafe, buffer.size) }
        return if result != 0
        path = String.new(buffer.to_unsafe)
        path.empty? ? nil : path
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def umask : UInt16
      {% if flag?(:freebsd) %}
        value = 0_u16
        result = with_kinfo("procstat_getumask") { |handle, kinfo| LibProcstat.procstat_getumask(handle, kinfo, pointerof(value)) }
        raise Procstat.failure("procstat_getumask", pid) if result != 0
        value
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The FreeBSD version the binary was built for (`__FreeBSD_version`).
    def osrel : Int32
      {% if flag?(:freebsd) %}
        value = 0
        result = with_kinfo("procstat_getosrel") { |handle, kinfo| LibProcstat.procstat_getosrel(handle, kinfo, pointerof(value)) }
        raise Procstat.failure("procstat_getosrel", pid) if result != 0
        value
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # All supplementary groups (`procstat -s`).
    def all_groups : Array(UInt32)
      {% if flag?(:freebsd) %}
        with_kinfo("procstat_getgroups") do |handle, kinfo|
          count = 0_u32
          list = LibProcstat.procstat_getgroups(handle, kinfo, pointerof(count))
          raise Procstat.failure("procstat_getgroups", pid) if list.null?
          begin
            Array.new(count.to_i) { |index| list[index] }
          ensure
            LibProcstat.procstat_freegroups(handle, list)
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Its resource limits (`procstat -l`); `nil` is unlimited.
    def limits : Hash(Limit, {UInt64?, UInt64?})
      {% if flag?(:freebsd) %}
        with_kinfo("procstat_getrlimit") do |handle, kinfo|
          Limit.values.to_h do |limit|
            value = LibProcstat::Rlimit.new
            if LibProcstat.procstat_getrlimit(handle, kinfo, limit.value, pointerof(value)) != 0
              raise Procstat.failure("procstat_getrlimit", pid)
            end
            {limit, {unlimited(value.cur), unlimited(value.max)}}
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # The current usage counted against each limit (`procstat -L`), for
    # the resources the kernel tracks.
    def limit_usage : Hash(Limit, UInt64)
      {% if flag?(:freebsd) %}
        with_kinfo("procstat_getrlimitusage") do |handle, kinfo|
          count = 0_u32
          list = LibProcstat.procstat_getrlimitusage(handle, kinfo, pointerof(count))
          raise Procstat.failure("procstat_getrlimitusage", pid) if list.null?
          begin
            result = {} of Limit => UInt64
            count.times do |index|
              limit = Limit.from_value?(index.to_i32)
              result[limit] = list[index] if limit && list[index] != UInt64::MAX
            end
            result
          ensure
            LibProcstat.procstat_freerlimitusage(handle, list)
          end
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Its rctl(8) subject, for limits and racct usage (`Rctl.process`).
    def rctl : Rctl::Subject
      Rctl.process(pid)
    end

    def to_s(io : IO) : Nil
      io << pid << ' ' << command
    end

    def inspect(io : IO) : Nil
      io << "#<FreeBSD::Procstat::Process pid=" << pid << " command=" << command.inspect
      io << " uid=" << uid << " state=" << state
      io << " jid=" << jid if jailed?
      io << '>'
    end

    def ==(other : Process) : Bool
      pid == other.pid && started_at == other.started_at
    end

    private def unlimited(value : UInt64) : UInt64?
      value == RLIM_INF ? nil : value
    end

    private def strings(op : String, & : LibProcstat::Procstat, Void* -> UInt8**) : Array(String)
      {% if flag?(:freebsd) %}
        with_kinfo(op) do |handle, kinfo|
          list = yield handle, kinfo
          raise Procstat.failure(op, pid) if list.null?
          result = [] of String
          index = 0
          while (entry = list[index]) && !entry.null?
            result << String.new(entry)
            index += 1
          end
          result
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # :nodoc:
    # Runs the block with a libprocstat handle and this kinfo_proc. The
    # handle is closed afterwards (it owns argv/envv buffers).
    #
    # libprocstat finds the process by its pid only, so first the pid is looked
    # up again and its start time compared: when the process exited and the pid
    # went to another process, `NotFoundError` is raised instead of returning
    # that process's arguments, environment or files. (A pid can still be
    # reused between this check and the call; the window is microseconds.)
    def with_kinfo(op : String, & : LibProcstat::Procstat, Void* -> T) : T forall T
      {% if flag?(:freebsd) %}
        current = Procstat.process?(pid)
        unless current && current == self
          raise NotFoundError.new(op, "#{op} pid #{pid}: the process is gone (or the pid was reused)", Errno::ESRCH)
        end
        handle = LibProcstat.procstat_open_sysctl
        raise Error.from_errno("procstat_open_sysctl", "") if handle.null?
        begin
          Errno.value = Errno::NONE
          yield handle, @record.bytes.to_unsafe.as(Void*)
        ensure
          LibProcstat.procstat_close(handle)
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end
  end

  # Resource limits (`getrlimit(2)`; `Process#limits`).
  enum Limit
    Cpu          =  0 # seconds
    FileSize     =  1
    Data         =  2
    Stack        =  3
    Core         =  4
    Rss          =  5
    MemoryLocked =  6
    Processes    =  7
    OpenFiles    =  8
    SocketBuffer =  9
    VirtualMem   = 10
    Pseudoterms  = 11
    Swap         = 12
    Kqueues      = 13
    Umtx         = 14
    PipeBuffer   = 15
  end

  @@page_size : UInt64? = nil

  # :nodoc:
  def self.page_size : UInt64
    @@page_size ||= begin
      {% if flag?(:freebsd) %}
        LibProcstat.getpagesize.to_u64
      {% else %}
        4096_u64
      {% end %}
    end
  end

  # :nodoc:
  # The failure of a libprocstat call on `pid`: a vanished process reads
  # as NotFoundError.
  def self.failure(op : String, pid : Int32, errno : Errno = Errno.value) : Error
    errno = Errno::ESRCH if errno.none? && process?(pid).nil?
    errno = Errno::EIO if errno.none?
    Error.from_errno(op, "pid #{pid}", errno)
  end

  # :nodoc:
  # kern.proc.<op>.<arg>: the kinfo_proc records.
  def self.query(op : Int32, arg : Int32?, subject : String) : Array(Record)
    {% if flag?(:freebsd) %}
      mib = arg ? StaticArray[Sysctl::CTL_KERN, Sysctl::KERN_PROC, op, arg] : StaticArray[Sysctl::CTL_KERN, Sysctl::KERN_PROC, op, 0]
      length = arg || op != Sysctl::KERN_PROC_ALL ? 4_u32 : 3_u32
      loop do
        size = LibC::SizeT.new(0)
        if LibProcstat.sysctl(mib.to_unsafe, length, nil, pointerof(size), nil, 0) != 0
          raise Error.from_errno("sysctl(kern.proc)", subject)
        end
        return [] of Record if size.zero?
        size += size // 4 # room for processes started in between
        buffer = Bytes.new(size)
        if LibProcstat.sysctl(mib.to_unsafe, length, buffer.to_unsafe.as(Void*), pointerof(size), nil, 0) != 0
          next if Errno.value.enomem?
          raise Error.from_errno("sysctl(kern.proc)", subject)
        end
        records = [] of Record
        offset = 0
        while offset + KP::SIZE <= size
          record = Record.new(buffer[offset, KP::SIZE])
          step = record.i32(KP::STRUCTSIZE)
          raise SystemError.new("sysctl(kern.proc)", "unexpected kinfo_proc size #{step}") unless step == KP::SIZE
          records << record
          offset += step
        end
        return records
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Every process (`ps ax`); `user:` (uid or name) or `jail:` (a jid or
  # anything with a `jid`, like `FreeBSD::Jail::Handle`) narrow it down.
  def self.processes(*, user : Int | String? = nil, jail = nil) : Array(Process)
    records = if user
                uid = user.is_a?(String) ? (System::User.find_by(name: user).id.to_i rescue raise NotFoundError.new("getpwnam", "no user #{user.inspect}")) : user.to_i
                query(Sysctl::KERN_PROC_UID, uid, "uid #{uid}")
              else
                query(Sysctl::KERN_PROC_PROC, 0, "all processes")
              end
    list = records.map { |record| Process.new(record) }
    if jail
      jid = jail_id(jail)
      list.select! { |process| process.jid == jid }
    end
    list
  end

  # The process `pid`. Raises `NotFoundError` when there is none.
  def self.process(pid : Int) : Process
    process?(pid) || raise NotFoundError.new("sysctl(kern.proc)", "sysctl(kern.proc) pid #{pid}: No such process", Errno::ESRCH)
  end

  def self.process?(pid : Int) : Process?
    query(Sysctl::KERN_PROC_PID, pid.to_i32, "pid #{pid}").first?.try { |record| Process.new(record) }
  rescue NotFoundError
    nil
  end

  # This process.
  def self.current : Process
    process(::Process.pid)
  end

  # The child processes of `pid`.
  def self.children(pid : Int) : Array(Process)
    processes.select { |process| process.ppid == pid }
  end

  private def self.jail_id(jail) : Int32
    case jail
    when Int    then jail.to_i32
    when String then jail.to_i32? || raise ArgumentError.new("jail: expected a jid, got #{jail.inspect} (use FreeBSD::Jail::Handle#processes for names)")
    else             jail.jid.to_i32
    end
  end
end
