require "../rctl"
require "../pf"
require "../dummynet"
require "../net"
require "./net"
require "./rctl"
require "./handle"

module FreeBSD::Jail
  # pf is not set up to evaluate the throttle rules (see `Handle#throttle`).
  class ThrottleError < Error
    def initialize(message : String)
      super("throttle", message)
    end
  end

  # The network, CPU and disk limits `Handle#throttle` set for a jail: two
  # dummynet pipes (`download` into the jail, `upload` out of it), the pf
  # `match` rules in the anchor `throttle/<jail>` that send the jail's
  # traffic through them, and the jail's rctl rules for `pcpu` (deny) and
  # the I/O rates (throttle).
  #
  # Everything is found by the jail's name, so `Throttle.find` and
  # `Throttle.remove` also work for a jail that is already gone.
  class Throttle
    # Every throttled jail gets the anchor `ANCHOR/<jail name>`. The main pf
    # rule set must call `anchor "throttle/*"`, before any `quick` rule that
    # would end the evaluation first.
    ANCHOR = "throttle"

    # The pipe numbers `Handle#throttle` allocates from, two per jail.
    PIPES = 40000..59999

    # The rctl rules a throttle owns: the resource and its action.
    RCTL = {
      Rctl::Resource::Pcpu      => Rctl::Action::DENY,
      Rctl::Resource::Readbps   => Rctl::Action::THROTTLE,
      Rctl::Resource::Writebps  => Rctl::Action::THROTTLE,
      Rctl::Resource::Readiops  => Rctl::Action::THROTTLE,
      Rctl::Resource::Writeiops => Rctl::Action::THROTTLE,
    }

    # The jail's name.
    getter jail : String
    # The pipe for traffic into the jail.
    getter download : Dummynet::Pipe?
    # The pipe for traffic out of the jail.
    getter upload : Dummynet::Pipe?
    # The pf rules in `anchor`.
    getter rules : Array(PF::Rule)
    # The jail's rctl rules for the resources in `RCTL`.
    getter limits : Array(Rctl::Rule)

    def initialize(@jail : String, @download : Dummynet::Pipe?, @upload : Dummynet::Pipe?,
                   @rules : Array(PF::Rule), @limits : Array(Rctl::Rule))
    end

    # The pf anchor of the jail's rules (`throttle/<jail>`).
    def anchor : String
      Throttle.anchor(@jail)
    end

    # :ditto:
    def self.anchor(jail : String) : String
      "#{ANCHOR}/#{jail}"
    end

    # The throttle of the jail named `jail`, or nil when it has no rules,
    # pipes or limits.
    def self.find(jail : String) : Throttle?
      rules = anchor_rules(jail)
      down, up = pipe_numbers(rules)
      limits = rctl_rules(jail)
      return if rules.empty? && limits.empty?
      new(jail, down.try { |number| Dummynet.pipe?(number) }, up.try { |number| Dummynet.pipe?(number) }, rules, limits)
    end

    # Every throttle, including those of jails that are gone (their anchor
    # and pipes stay until `Throttle.remove`).
    def self.all : Array(Throttle)
      names = anchor_exists?(ANCHOR) ? PF.anchors(ANCHOR) : [] of String
      names.compact_map { |name| find(name) }
    end

    # Removes the throttle of the jail named `jail`: its pf rules, pipes and
    # rctl rules. The pf states of `addresses` are removed first, because
    # dummynet drops the packets of states whose pipe is gone (see
    # `Handle#unthrottle`, which passes the jail's addresses).
    def self.remove(jail : String, addresses : Enumerable(String) = [] of String) : Nil
      remove_network(jail, addresses)
      remove_limits(jail)
    end

    # True when pf runs and the main rule set calls the throttle anchors
    # (`anchor "throttle/*"`).
    def self.pf_ready? : Bool
      PF.running? && PF.rules("").any? { |rule| calls_anchors?(rule.anchor_call) }
    rescue PF::Error
      false
    end

    # :nodoc:
    def self.calls_anchors?(call : String?) : Bool
      return false unless call
      call = call.lchop('/')
      call == "*" || call == ANCHOR || call == "#{ANCHOR}/*"
    end

    # The pf rules that send a jail's traffic through its pipes: on the host
    # side of its interfaces (a vnet jail) or by its addresses (any other
    # jail). `match` rules only pick the pipes; whether a packet passes is
    # up to the other rules. The pipe a state uses is chosen by the
    # direction of its first packet, the reply pipe for the other one.
    def self.definition(down_pipe : Int, up_pipe : Int, *, interfaces : Array(String) = [] of String,
                        addresses : Array(String) = [] of String) : PF::Definition
      raise ArgumentError.new("throttle needs interfaces or addresses") if interfaces.empty? && addresses.empty?
      definition = PF::Definition.new
      down = down_pipe.to_i
      up = up_pipe.to_i
      if interfaces.empty?
        definition.match :out, from: addresses, dnpipe: {up, down} # the jail sends
        definition.match :in, to: addresses, dnpipe: {down, up}    # the jail receives
      else
        definition.match :in, on: interfaces, dnpipe: {up, down}  # from the jail
        definition.match :out, on: interfaces, dnpipe: {down, up} # to the jail
      end
      definition
    end

    # Two consecutive pipe numbers in `PIPES` that are neither a pipe nor a
    # scheduler in `used`.
    def self.free_pipes(used : Enumerable(Int32)) : {Int32, Int32}
      taken = used.to_set
      PIPES.step(2) do |number|
        return {number, number + 1} unless taken.includes?(number) || taken.includes?(number + 1)
      end
      raise ThrottleError.new("no free dummynet pipe numbers in #{PIPES}")
    end

    # The lock file that serialises choosing and releasing pipe numbers
    # between processes (the pipe numbers are one kernel-wide namespace).
    LOCK_PATH = "/var/run/freebsd-cr-throttle.lock"

    # Runs the block holding an exclusive `flock(2)` on *path*, so two
    # concurrent `throttle` / `unthrottle` calls (in any process) cannot pick
    # the same free pipe pair. The lock file is opened without following a
    # symlink.
    # :nodoc:
    def self.locked(path : String = LOCK_PATH, & : -> T) : T forall T
      fd = LibC.open(path, LibC::O_RDWR | LibC::O_CREAT | LibC::O_NOFOLLOW | 0x00100000, 0o600)
      raise ThrottleError.new("cannot open #{path}: #{Errno.value.message}") if fd < 0
      file = IO::FileDescriptor.new(fd)
      begin
        file.flock_exclusive { yield }
      ensure
        file.close
      end
    end

    # :nodoc:
    def self.configure(jail : String, *, interfaces : Array(String), addresses : Array(String),
                       download : Int?, upload : Int?, delay : Time::Span?, packet_loss : Float64?,
                       queue_size : Int?) : Nil
      locked { configure_locked(jail, interfaces, addresses, download, upload, delay, packet_loss, queue_size) }
    end

    private def self.configure_locked(jail : String, interfaces : Array(String), addresses : Array(String),
                                      download : Int?, upload : Int?, delay : Time::Span?, packet_loss : Float64?,
                                      queue_size : Int?) : Nil
      down, up = pipe_numbers(anchor_rules(jail))
      unless down && up
        used = Dummynet.pipes.map(&.number) + Dummynet.schedulers.map(&.number)
        down, up = free_pipes(used)
      end
      {down => download, up => upload}.each do |number, bandwidth|
        Dummynet.configure_pipe(number, bandwidth: bandwidth || 0, delay: delay || Time::Span.zero,
          packet_loss: packet_loss || 0.0, queue_size: queue_size)
      end
      PF.load(definition(down, up, interfaces: interfaces, addresses: addresses), anchor: anchor(jail))
    end

    # :nodoc:
    def self.configure_limits(jail : String, cpu : Int?, read_bps, write_bps, read_iops : Int?, write_iops : Int?) : Nil
      remove_limits(jail)
      subject = Rctl.jail(jail)
      rules = [] of Rctl::Rule
      {
        Rctl::Resource::Pcpu      => cpu,
        Rctl::Resource::Readbps   => read_bps,
        Rctl::Resource::Writebps  => write_bps,
        Rctl::Resource::Readiops  => read_iops,
        Rctl::Resource::Writeiops => write_iops,
      }.each do |resource, amount|
        rules << Rctl::Rule.new(subject, resource, amount, RCTL[resource]) if amount
      end
      Rctl.add(rules) unless rules.empty?
    end

    # :nodoc:
    def self.remove_network(jail : String, addresses : Enumerable(String)) : Nil
      locked { remove_network_locked(jail, addresses) }
    end

    private def self.remove_network_locked(jail : String, addresses : Enumerable(String)) : Nil
      rules = anchor_rules(jail)
      return if rules.empty?
      PF.flush(anchor(jail))
      addresses.each do |address|
        PF.kill_states(from: address)
        PF.kill_states(to: address)
      end
      pipe_numbers(rules).each { |number| Dummynet.delete_pipe(number) if number && Dummynet.pipe?(number) }
    end

    # :nodoc:
    def self.remove_limits(jail : String) : Nil
      rctl_rules(jail).each { |rule| Rctl.remove(rule) }
    end

    private def self.anchor_rules(jail : String) : Array(PF::Rule)
      return [] of PF::Rule unless anchor_exists?(anchor(jail))
      PF.rules(anchor(jail))
    end

    private def self.anchor_exists?(path : String) : Bool
      PF.anchor?(path)
    rescue PF::Error
      false
    end

    # The download and upload pipe of the rules `definition` makes: the
    # first rule is the jail's own direction, `dnpipe(up, down)`.
    private def self.pipe_numbers(rules : Array(PF::Rule)) : {Int32?, Int32?}
      target = rules.compact_map(&.dummynet).first?
      return {nil, nil} unless target && target.reply_number.positive?
      {target.reply_number.to_i32, target.number.to_i32}
    end

    private def self.rctl_rules(jail : String) : Array(Rctl::Rule)
      return [] of Rctl::Rule unless Rctl.enabled?
      Rctl.rules(Rctl.jail(jail)).select { |rule| RCTL[rule.resource]? == rule.action }
    end
  end

  class Handle
    # Limits the jail's network traffic with two dummynet pipes, and its
    # CPU and disk use with rctl. `download` and `upload` are bits per
    # second (0 or nil: unlimited); `delay`, `packet_loss` and `queue_size`
    # apply to both pipes. `cpu` is a percentage of one core (rctl `pcpu`,
    # deny: the jail is slowed down); the I/O rates are bytes or operations
    # per second (rctl, throttle).
    #
    # pf `match` rules in the anchor `throttle/<jail>` send the traffic
    # through the pipes: for a vnet jail on the host side of its epairs
    # (or `interface`), for any other jail by its addresses. The main pf
    # rule set must call `anchor "throttle/*"` and pf must be enabled;
    # otherwise this raises `ThrottleError` (`check_pf: false` skips that
    # check).
    #
    # Calling it again replaces the settings: the pipes are reconfigured in
    # place, so connections already shaped get the new rates at once. pf
    # applies the rules to new connections; existing ones stay unshaped.
    #
    # ```
    # jail.throttle(download: 50_000_000, upload: 10_000_000, cpu: 50)
    # jail.throttle?.try &.download.try &.bandwidth # => 50000000
    # jail.unthrottle
    # ```
    def throttle(*, download : Int? = nil, upload : Int? = nil, delay : Time::Span? = nil,
                 packet_loss : Float64? = nil, queue_size : Int? = nil, cpu : Int? = nil,
                 read_bps : Int | String? = nil, write_bps : Int | String? = nil,
                 read_iops : Int? = nil, write_iops : Int? = nil,
                 interface : String | Net::Interface | Array(String)? = nil,
                 check_pf : Bool = true) : Throttle
      jail_name = name
      if download || upload || delay || packet_loss || queue_size
        if check_pf && !Throttle.pf_ready?
          raise ThrottleError.new("pf must be enabled and its main rule set must call anchor \"#{Throttle::ANCHOR}/*\" " \
                                  "(before quick rules); pass check_pf: false to load the rules anyway")
        end
        interfaces, addresses = throttle_match(interface)
        Throttle.configure(jail_name, interfaces: interfaces, addresses: addresses, download: download,
          upload: upload, delay: delay, packet_loss: packet_loss, queue_size: queue_size)
      else
        Throttle.remove_network(jail_name, throttle_addresses)
      end
      Throttle.configure_limits(jail_name, cpu, read_bps, write_bps, read_iops, write_iops)
      Throttle.find(jail_name) || Throttle.new(jail_name, nil, nil, [] of PF::Rule, [] of Rctl::Rule)
    end

    # The jail's current throttle (see `#throttle`), or nil.
    def throttle? : Throttle?
      Throttle.find(name)
    end

    # Removes the jail's throttle: its pf rules, pipes and rctl rules. The
    # pf states of the jail's addresses are removed too, since dummynet
    # drops the packets of states whose pipe is gone; the jail's
    # connections carry on unshaped where the rule set lets them.
    def unthrottle : Nil
      Throttle.remove(name, throttle_addresses)
    end

    # The host-side interfaces (vnet) or the addresses (otherwise) the
    # throttle rules match on.
    private def throttle_match(interface) : {Array(String), Array(String)}
      case interface
      when Array(String)  then return {interface, [] of String}
      when Net::Interface then return {[interface.name], [] of String}
      when String         then return {[interface], [] of String}
      end
      return {epair_host_sides, [] of String} if vnet?
      addresses = ip4 + ip6
      if addresses.empty? || self["ip4"] == "inherit" || self["ip6"] == "inherit"
        raise ArgumentError.new("jail #{name} has no addresses of its own to throttle by; pass interface:")
      end
      {[] of String, addresses}
    end

    # The host sides of the epairs in this vnet jail.
    private def epair_host_sides : Array(String)
      inside = in_vnet { Net.interfaces }.select { |iface| iface.kind == "epair" }
      peers = inside.map do |iface|
        original = iface.original_name
        original.ends_with?('b') ? original.rchop('b') + "a" : original.rchop('a') + "b"
      end
      host = Net.interfaces.select { |iface| peers.includes?(iface.original_name) }.map(&.name)
      raise ArgumentError.new("vnet jail #{name} has no epair to throttle on; pass interface:") if host.empty?
      host
    end

    private def vnet? : Bool
      self["vnet"] == "new"
    rescue UnknownParamError
      false
    end

    # The addresses whose pf states go when the throttle is removed.
    private def throttle_addresses : Array(String)
      return [] of String unless exists?
      if vnet?
        in_vnet { Net.interfaces }.reject(&.loopback?).flat_map(&.addresses)
          .map(&.ip).reject(&.starts_with?("fe80:"))
      else
        ip4 + ip6
      end
    rescue Error | Net::Error
      [] of String
    end
  end
end
