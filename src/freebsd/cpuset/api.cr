module FreeBSD::Cpuset
  # The process `pid` (default: this one).
  def self.process(pid : Int = -1) : Target
    Target.new(Target::Kind::Process, pid)
  end

  # The thread `tid` (default: the calling thread).
  def self.thread(tid : Int = -1) : Target
    Target.new(Target::Kind::Thread, tid)
  end

  # The jail `jid`: its CPUs bound every process in it.
  def self.jail(jid : Int) : Target
    Target.new(Target::Kind::Jail, jid)
  end

  # The cpuset with id `id`.
  def self.set(id : Int) : Target
    Target.new(Target::Kind::Set, id)
  end

  # The interrupt `irq` (`cpuset -x`).
  def self.irq(irq : Int) : Target
    Target.new(Target::Kind::Irq, irq)
  end

  # The NUMA memory domain `domain`: `cpus` are the CPUs local to it.
  def self.domain(domain : Int) : Target
    Target.new(Target::Kind::Domain, domain)
  end

  # Every CPU the system (or, inside a jail, the jail) has: the root set.
  def self.cpus : Array(Int32)
    get_affinity({% if flag?(:freebsd) %}LibCpuset::CPU_LEVEL_ROOT{% else %}1{% end %},
      Target::Kind::Process.value, -1_i64, "root set")
  end

  # The number of NUMA memory domains (`vm.ndomains`).
  def self.domain_count : Int32
    {% if flag?(:freebsd) %}
      value = 0
      size = LibC::SizeT.new(sizeof(Int32))
      return 1 unless LibC.sysctlbyname("vm.ndomains", pointerof(value).as(Void*), pointerof(size), nil, 0) == 0
      value
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Creates a new cpuset, moves this process into it (cpuset(2)) and, with
  # `cpus`, restricts the set to them. Returns the set. Children inherit it;
  # a process can then not widen its CPUs beyond the set. Creating a set
  # needs no privilege; restricting one needs root (pin the process with
  # `process.cpus=` instead).
  def self.create(cpus : CPUs? = nil) : Target
    {% if flag?(:freebsd) %}
      setid = 0
      raise Error.from_errno("cpuset", "new set") if LibCpuset.cpuset(pointerof(setid)) != 0
      set = self.set(setid)
      set.pin(cpus) if cpus
      set
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # :nodoc:
  def self.get_affinity(level : Int32, which : Int32, id : Int64, subject : String) : Array(Int32)
    {% if flag?(:freebsd) %}
      mask = Array(UInt64).new(LibCpuset::CPU_MAXSIZE // 64, 0_u64)
      # Crystal's LibC binds cpuset_getaffinity without its return value;
      # a failure is told by errno, which a successful call leaves alone.
      Errno.value = Errno::NONE
      LibC.cpuset_getaffinity(level, which, id, mask.size * 8, mask.to_unsafe.as(UInt8*))
      errno = Errno.value
      raise Error.from_errno("cpuset_getaffinity", subject, errno) unless errno.none?
      from_mask(mask)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # :nodoc:
  def self.set_affinity(level : Int32, which : Int32, id : Int64, cpus : Array(Int32), subject : String) : Nil
    {% if flag?(:freebsd) %}
      raise ArgumentError.new("an empty CPU list would leave nothing to run on") if cpus.empty?
      mask = to_mask(cpus, LibCpuset::CPU_MAXSIZE)
      if LibCpuset.cpuset_setaffinity(level, which, id, mask.size * 8, mask.to_unsafe) != 0
        raise Error.from_errno("cpuset_setaffinity", "#{subject} to #{format(cpus)}")
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
