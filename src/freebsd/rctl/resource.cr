module FreeBSD::Rctl
  # What the kernel accounts (see rctl(8), RESOURCES). The kernel name of a
  # resource is its member name in lower case (`Memoryuse` -> `"memoryuse"`);
  # in method arguments a symbol works too (`:memoryuse`).
  enum Resource
    # CPU time, in seconds.
    Cputime
    # Data size, in bytes.
    Datasize
    # Stack size, in bytes.
    Stacksize
    # Core dump size, in bytes.
    Coredumpsize
    # Resident set size, in bytes.
    Memoryuse
    # Locked memory, in bytes.
    Memorylocked
    # Number of processes.
    Maxproc
    # File descriptor table size.
    Openfiles
    # Address space limit, in bytes.
    Vmemoryuse
    # Number of PTYs.
    Pseudoterminals
    # Swap space that may be reserved or used, in bytes.
    Swapuse
    # Number of threads.
    Nthr
    # Number of queued SysV messages.
    Msgqqueued
    # SysV message queue size, in bytes.
    Msgqsize
    # Number of SysV message queues.
    Nmsgq
    # Number of SysV semaphores.
    Nsem
    # Number of SysV semaphores modified in a single semop(2) call.
    Nsemop
    # Number of SysV shared memory segments.
    Nshm
    # SysV shared memory size, in bytes.
    Shmsize
    # Wallclock time, in seconds.
    Wallclock
    # %CPU, in percents of a single CPU core.
    Pcpu
    # Filesystem reads, in bytes per second.
    Readbps
    # Filesystem writes, in bytes per second.
    Writebps
    # Filesystem reads, in operations per second.
    Readiops
    # Filesystem writes, in operations per second.
    Writeiops

    # The kernel's name (`"memoryuse"`).
    def kernel_name : String
      to_s.downcase
    end

    # True for resources measured in bytes (or bytes per second).
    def bytes? : Bool
      in?(Datasize, Stacksize, Coredumpsize, Memoryuse, Memorylocked, Vmemoryuse,
        Swapuse, Msgqsize, Shmsize, Readbps, Writebps)
    end

    # True for resources measured in seconds.
    def seconds? : Bool
      in?(Cputime, Wallclock)
    end

    # True for rate resources, the only ones the `throttle` action applies to.
    def rate? : Bool
      in?(Readbps, Writebps, Readiops, Writeiops)
    end

    # The resource with kernel name `name`, or nil for one this binding does
    # not know (a newer kernel).
    def self.from_kernel?(name : String) : Resource?
      parse?(name)
    end
  end

  # What happens when a rule's amount is exceeded (see rctl(8), ACTIONS):
  # `deny`, `log`, `devctl`, `throttle`, or a signal sent to the offending
  # process (`sigterm`, `sigkill`, `sigxcpu`, …).
  #
  # Methods that take an action accept a `Symbol` (`:deny`, `:sigterm`), a
  # `Signal` (`Signal::XCPU`) or an `Action`.
  struct Action
    # Kernel action names (kern_rctl.c).
    NAMES = %w[sighup sigint sigquit sigill sigtrap sigabrt sigemt sigfpe sigkill
      sigbus sigsegv sigsys sigpipe sigalrm sigterm sigurg sigstop sigtstp sigcont
      sigchld sigttin sigttou sigio sigxcpu sigxfsz sigvtalrm sigprof sigwinch
      siginfo sigusr1 sigusr2 sigthr deny log devctl throttle]

    getter name : String

    def initialize(name : String | Symbol)
      name = name.to_s.downcase
      raise ArgumentError.new("unknown rctl action: #{name}") unless NAMES.includes?(name)
      @name = name
    end

    def initialize(signal : Signal)
      initialize("sig#{signal.to_s.downcase}")
    end

    DENY     = new("deny")
    LOG      = new("log")
    DEVCTL   = new("devctl")
    THROTTLE = new("throttle")

    # Converts the forms methods accept into an `Action`.
    def self.from(action : Action | Symbol | String | Signal) : Action
      action.is_a?(Action) ? action : new(action)
    end

    def deny? : Bool
      @name == "deny"
    end

    def signal? : Bool
      @name.starts_with?("sig")
    end

    # The signal of a signal action, if Crystal knows it.
    def signal : Signal?
      Signal.parse?(@name.lchop("sig")) if signal?
    end

    def to_s(io : IO) : Nil
      io << @name
    end
  end

  # Converts an amount to the integer the kernel expects:
  #
  # - `Int`: as is (bytes, seconds, percent or a count, see `Resource`)
  # - `String`: a number with an optional expand_number(3) suffix, powers of
  #   1024 (`"512m"`, `"2G"`, `"64k"`), like rctl(8)
  # - `Time::Span`: whole seconds (for `cputime` and `wallclock`)
  def self.amount(value : Int | String | Time::Span) : Int64
    case value
    in Int
      raise ArgumentError.new("rctl amounts are not negative: #{value}") if value < 0
      value.to_i64
    in Time::Span
      raise ArgumentError.new("rctl amounts are not negative: #{value}") if value.negative?
      value.total_seconds.to_i64
    in String
      match = value.strip.match(/\A(\d+)\s*([kmgtpe])?b?\z/i) || raise ArgumentError.new("not an rctl amount: #{value.inspect}")
      number = match[1].to_i64
      shift = match[2]?.try { |unit| 10 * ("kmgtpe".index!(unit.downcase) + 1) } || 0
      raise ArgumentError.new("rctl amount out of range: #{value}") if shift > 0 && number > (Int64::MAX >> shift)
      number << shift
    end
  end
end
