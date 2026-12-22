require "../cpuset"
require "./spec"
require "./guest"

# CPU placement for bhyve guests (`Spec#numa`, `#pin`, `#host_cpus`, `Guest#cpuset`). Opt-in: `require "freebsd/bhyve/cpuset"`.
class FreeBSD::Bhyve::Spec
  # A guest NUMA domain (`-n`, bhyve_config `domains.N.*`): domain `id`
  # (0..7) holds vCPUs `cpus` and `size` of the guest memory (default: the
  # memory split evenly over the domains). `policy` is the domainset(9)
  # policy for the host memory behind it, as for `cpuset -n`
  # (`"prefer:0"`, `"round-robin:0-1"`). Needs a boot ROM (`uefi`), not
  # bhyveload.
  #
  # ```
  # cpus 4
  # memory "4G"
  # uefi
  # numa 0, cpus: 0..1, size: "2G"
  # numa 1, cpus: 2..3, size: "2G", policy: "prefer:1"
  # ```
  def numa(id : Int, cpus : Cpuset::CPUs, size : String | Int? = nil, policy : String? = nil) : Nil
    invalid("NUMA domain must be 0..7") unless 0 <= id < 8
    list = Cpuset.list(cpus)
    invalid("NUMA domain #{id} needs at least one vCPU") if list.empty?
    prefix = "domains.#{id}"
    # as bhyve's -n writes it: runs as ranges ("0-1", not "0,1")
    @globals["#{prefix}.cpus"] = list.chunk_while { |a, b| b == a + 1 }
      .join(',') { |run| run.size == 1 ? run[0].to_s : "#{run[0]}-#{run[-1]}" }
    size ? (@globals["#{prefix}.size"] = check_size(size)) : @globals.delete("#{prefix}.size")
    if policy
      invalid("bad NUMA policy #{policy.inspect}") unless policy =~ /\A(first-touch|round-robin|prefer|interleave)(:[0-9,\-]+|:all)?\z/
      @globals["#{prefix}.domain_policy"] = policy
    else
      @globals.delete("#{prefix}.domain_policy")
    end
  end

  # Pins vCPU `vcpu` to host CPUs `cpus` (`-p vcpu:cpu`, bhyve_config
  # `vcpu.N.cpuset`): `pin 0, 2`, `pin 1, "4-5"`.
  def pin(vcpu : Int, cpus : Cpuset::CPUs) : Nil
    invalid("vcpu must be 0..#{UInt16::MAX - 2}") unless 0 <= vcpu < UInt16::MAX - 1
    list = Cpuset.list(cpus)
    invalid("pin needs at least one host CPU") if list.empty?
    @globals["vcpu.#{vcpu}.cpuset"] = list.join(',')
  end

  # Bounds the whole bhyve process (vCPU and device threads) to host CPUs
  # `cpus`, right after it starts (cpuset(2)); see `Guest#cpuset`.
  def host_cpus(cpus : Cpuset::CPUs) : Nil
    list = Cpuset.list(cpus)
    invalid("host_cpus needs at least one CPU") if list.empty?
    @host_cpu_list = list
  end

  # The host CPUs of `host_cpus`, if any.
  getter host_cpu_list : Array(Int32)? = nil
end

class FreeBSD::Bhyve::Guest
  # Bounds the bhyve process to the spec's `host_cpus`; kills it if the
  # kernel refuses.
  protected def apply_host_cpus : Nil
    return unless cpus = @spec.host_cpu_list
    cpuset.pin(cpus)
  rescue ex
    destroy rescue nil
    raise ex
  end

  # The bhyve process as a cpuset target: which host CPUs the guest runs
  # on (`cpuset.cpus`, `cpuset.cpus = "2-3"`). See `FreeBSD::Cpuset`.
  def cpuset : Cpuset::Target
    Cpuset.process(pid)
  end
end
