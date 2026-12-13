module FreeBSD::Cpuset
  # NUMA memory allocation policies (`cpuset -n policy:domains`).
  enum Policy
    RoundRobin = 1
    FirstTouch = 2
    Prefer     = 3
    Interleave = 4

    # The name cpuset(1) uses (`"first-touch"`).
    def kernel_name : String
      case self
      in RoundRobin then "round-robin"
      in FirstTouch then "first-touch"
      in Prefer     then "prefer"
      in Interleave then "interleave"
      end
    end
  end

  # A memory domain policy: which domains, and how to allocate from them.
  record Domains, policy : Policy, domains : Array(Int32) do
    def to_s(io : IO) : Nil
      io << policy.kernel_name << ':' << Cpuset.format(domains)
    end
  end

  # What a cpuset call is about: a process, a thread, a jail, a numbered
  # cpuset, an IRQ or a NUMA domain. Build one with `Cpuset.process`,
  # `.thread`, `.jail`, `.set`, `.irq` or `.domain`.
  #
  # ```
  # proc = FreeBSD::Cpuset.process(pid)
  # proc.cpus         # => [0, 1, 2, 3, 4, 5, 6, 7]
  # proc.cpus = "0-1" # pin it (all its threads)
  # proc.available    # what its cpuset allows
  # proc.cpuset_id    # => 3
  # proc.domains      # => first-touch:0
  # ```
  struct Target
    enum Kind
      Thread  = 1
      Process = 2
      Set     = 3
      Irq     = 4
      Jail    = 5
      Domain  = 6
    end

    getter kind : Kind
    getter id : Int64

    def initialize(@kind : Kind, id : Int)
      @id = id.to_i64
    end

    def_equals_and_hash @kind, @id

    # The CPUs it runs on (or may run on: its own mask, `cpuset -g`).
    def cpus : Array(Int32)
      Cpuset.get_affinity(level_which, which, @id, to_s)
    end

    # Pins it to `cpus` (`cpuset -l`). For a process this sets every
    # thread; for a jail or set it bounds everything in it.
    def cpus=(cpus : CPUs) : CPUs
      pin(cpus)
      cpus
    end

    # :ditto:
    def pin(cpus : CPUs) : Nil
      Cpuset.set_affinity(level_which, which, @id, Cpuset.list(cpus), to_s)
    end

    # The CPUs its cpuset allows (`cpuset -g -c`): what `#cpus` may be set
    # to. Not for IRQs and domains.
    def available : Array(Int32)
      Cpuset.get_affinity(LibCpuset::CPU_LEVEL_CPUSET, which, @id, to_s)
    end

    # The id of the cpuset it belongs to (`cpuset -g -i`).
    def cpuset_id : Int32
      {% if flag?(:freebsd) %}
        setid = 0
        if LibCpuset.cpuset_getid(LibCpuset::CPU_LEVEL_CPUSET, which, @id, pointerof(setid)) != 0
          raise Error.from_errno("cpuset_getid", to_s)
        end
        setid
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Moves it into cpuset `set` (`cpuset -s set -p pid`): it then gets that
    # set's CPUs. For processes, threads and jails.
    def assign(set : Int) : Nil
      {% if flag?(:freebsd) %}
        if LibCpuset.cpuset_setid(which, @id, set.to_i32) != 0
          raise Error.from_errno("cpuset_setid", "#{self} to set #{set}")
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Its memory domain policy (`cpuset -g` "domain policy").
    def domains : Domains
      {% if flag?(:freebsd) %}
        mask = Array(UInt64).new(LibCpuset::DOMAINSET_MAXSIZE // 64, 0_u64)
        policy = 0
        if LibCpuset.cpuset_getdomain(level_which, which, @id, mask.size * 8, mask.to_unsafe, pointerof(policy)) != 0
          raise Error.from_errno("cpuset_getdomain", to_s)
        end
        Domains.new(Policy.from_value(policy), Cpuset.from_mask(mask))
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Sets its memory domain policy (`cpuset -n policy:domains`).
    def set_domains(domains : CPUs, policy : Policy = Policy::RoundRobin) : Nil
      {% if flag?(:freebsd) %}
        mask = Cpuset.to_mask(Cpuset.list(domains), LibCpuset::DOMAINSET_MAXSIZE)
        if LibCpuset.cpuset_setdomain(level_which, which, @id, mask.size * 8, mask.to_unsafe, policy.value) != 0
          raise Error.from_errno("cpuset_setdomain", "#{self} #{policy.kernel_name}:#{Cpuset.format(Cpuset.list(domains))}")
        end
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    def to_s(io : IO) : Nil
      io << @kind.to_s.downcase << ' ' << @id
    end

    private def which : Int32
      @kind.value
    end

    # A set's own mask is its CPUSET level; everything else has a WHICH mask.
    private def level_which : Int32
      @kind.set? ? LibCpuset::CPU_LEVEL_CPUSET : LibCpuset::CPU_LEVEL_WHICH
    end
  end
end
