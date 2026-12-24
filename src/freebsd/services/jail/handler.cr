require "./api"
require "./policy"
require "../../jail/all"
require "../../mount"
require "../../net"
require "../../rctl"
require "../trusted_root"

module FreeBSD::Services::Jail
  # The jail service: wraps `FreeBSD::Jail` (spec, mounts, rctl, cpuset,
  # vnet), `FreeBSD::Mount`, `FreeBSD::Rctl` and `FreeBSD::Net`. It runs as a
  # root process without `cap_enter` (`jail_set(2)`, `jail_attach(2)`, rctl
  # and nmount need root). A request never names a path or a command: the
  # client sends the jail's parameters, and the service decides the root, the
  # devfs mount, the securelevel and the parameter set; `start` and `stop` run
  # the fixed `/bin/sh /etc/rc` and `/bin/sh /etc/rc.shutdown jail` of the jail.
  #
  # Jails outlive the client and the service. Every jail the service creates
  # carries `meta.owner` (the policy's *owner*); at start the service takes
  # over the jails that carry it (they are persistent) and reports when one is
  # gone, so a restarted service finds its jails again.
  #
  # ```
  # policy = FreeBSD::Services::Jail::Policy.new(name: /[a-z][a-z0-9-]{0,30}/,
  #   root: FreeBSD::Services::Jail::Policy.below("/usr/local/jails"),
  #   hostname: /[a-z0-9.\-]{1,100}/, owner: "fbsd-hv", interface_description_prefix: "fbsd-hv:",
  #   cpus: (0..7).to_a, memory_max: "8G", processes_max: 2000, max_jails: 100)
  # server = FreeBSD::Services::Jail::Server.new(policy)
  # ```
  class Server < Api::Handler
    RC_START    = {"/bin/sh", ["/etc/rc"]}
    RC_SHUTDOWN = {"/bin/sh", ["/etc/rc.shutdown", "jail"]}

    getter policy : Policy

    def initialize(@policy : Policy = Policy.new)
      @jails = Set(String).new
      @lock = Mutex.new
      adopt_running if @policy.configured?
    end

    def create(config : Config) : Nil
      checked = @policy.check!(config)
      check_root!(checked.root)
      check_interface!(checked)
      @lock.synchronize do
        raise Api::Invalid.new(reason: "#{checked.name} already exists") if ::FreeBSD::Jail.find(checked.name, dying: true) || @jails.includes?(checked.name)
        raise Api::Invalid.new(reason: "too many jails (limit #{@policy.max_jails})") if @jails.size >= @policy.max_jails
        @jails << checked.name
      end
      begin
        build(checked)
      rescue ex
        @lock.synchronize { @jails.delete(checked.name) }
        raise ex
      end
      watch(checked.name)
      nil
    end

    def start(name : String) : Nil
      handle = owned!(name)
      run_in(handle, RC_START, @policy.start_timeout, "start")
    end

    def stop(name : String, timeout_seconds : Int32) : Nil
      raise Api::Invalid.new(reason: "timeout_seconds out of range (0..600)") unless 0 <= timeout_seconds <= 600
      handle = owned!(name)
      begin
        run_in(handle, RC_SHUTDOWN, timeout_seconds.seconds, "stop") if timeout_seconds > 0
      rescue Api::Failed
        # a jail whose shutdown fails or hangs is removed all the same
      end
      remove_jail(name, "removed")
    end

    def remove(name : String) : Nil
      @policy.configured!
      name = @policy.name!(name)
      return unless ::FreeBSD::Jail.find(name, dying: true)
      owned!(name)
      remove_jail(name, "removed")
    end

    def running : Array(Running)
      @policy.configured!
      @lock.synchronize do
        @jails.to_a.compact_map do |name|
          handle = ::FreeBSD::Jail.find(name)
          Running.new(name, handle.jid) if handle
        end
      end
    end

    def usage(name : String) : Usage
      owned!(name)
      used = ::FreeBSD::Rctl.jail(name).usage
      Usage.new(used[::FreeBSD::Rctl::Resource::Memoryuse]? || 0_i64, used[::FreeBSD::Rctl::Resource::Maxproc]? || 0_i64,
        used[::FreeBSD::Rctl::Resource::Pcpu]? || 0_i64)
    rescue ex : ::FreeBSD::Rctl::Error | ::FreeBSD::Jail::Error
      log("usage", name, ex)
      raise Api::Failed.new(operation: "usage")
    end

    # ---- internals ----

    # The jail called *name* if the service looks after it; `Invalid` for
    # anything else (a jail it did not create is not its to touch).
    private def owned!(name : String) : ::FreeBSD::Jail::Handle
      @policy.configured!
      name = @policy.name!(name)
      handle = ::FreeBSD::Jail.find(name)
      raise Api::Invalid.new(reason: "no such jail") unless handle && owner_of?(handle)
      handle
    rescue ex : ::FreeBSD::Jail::Error
      log("find", name, ex)
      raise Api::Failed.new(operation: "find")
    end

    private def owner_of?(handle : ::FreeBSD::Jail::Handle) : Bool
      handle["meta.owner"] == @policy.owner
    rescue ::FreeBSD::Jail::Error | KeyError
      false
    end

    # The jail's root must be a directory below trusted, root-owned parents
    # and carry a `dev` directory for the devfs mount.
    private def check_root!(root : String) : Nil
      reason = begin
        ::FreeBSD::Services::TrustedRoot.verify(root)
      rescue ::FreeBSD::SafeFS::Error
        "missing"
      end
      raise Api::Invalid.new(reason: "the root of the jail is not usable (#{reason})") if reason
      info = File.info?(root, follow_symlinks: false)
      raise Api::Invalid.new(reason: "the root of the jail is not a directory") unless info && info.directory?
      dev = File.info?(File.join(root, "dev"), follow_symlinks: false)
      raise Api::Invalid.new(reason: "the root of the jail has no dev directory") unless dev && dev.directory?
    end

    # The epair b side must carry this jail's description and be free.
    private def check_interface!(checked : Policy::Checked) : Nil
      name = checked.interface || return
      iface = ::FreeBSD::Net.interface?(name)
      unless iface && iface.kind == "epair" && iface.description == @policy.description(checked.name)
        raise Api::Invalid.new(reason: "#{name} is not the epair of #{checked.name}")
      end
    rescue ex : ::FreeBSD::Net::Error
      log("check_interface", checked.name, ex)
      raise Api::Failed.new(operation: "create")
    end

    private def build(checked : Policy::Checked) : Nil
      spec = ::FreeBSD::Jail::Spec.new(checked.name)
      spec.path(checked.root).hostname(checked.hostname).persist
      spec.enforce_statfs(@policy.enforce_statfs).devfs_ruleset(@policy.devfs_ruleset)
      spec.children(max: 0).meta("owner", @policy.owner)
      spec.mount_devfs("/dev", ruleset: @policy.devfs_ruleset)
      checked.params.each { |key, value| spec.param(key, value) }
      checked.cpus.try { |list| spec.cpus(list) }
      spec.limit(::FreeBSD::Rctl::Resource::Memoryuse, checked.memory)
      spec.limit(::FreeBSD::Rctl::Resource::Maxproc, checked.processes.to_u64)
      if interface = checked.interface
        spec.vnet_interface(interface)
      end
      spec.create
      nil
    rescue ex : ::FreeBSD::Jail::Error | ::FreeBSD::Rctl::Error | ::FreeBSD::Mount::Error | ::FreeBSD::Net::Error | ArgumentError
      log("create", checked.name, ex)
      raise Api::Failed.new(operation: "create")
    end

    # Runs a fixed command in the jail and waits for it, at most *timeout*;
    # a command that does not finish is killed.
    private def run_in(handle : ::FreeBSD::Jail::Handle, command : {String, Array(String)}, timeout : Time::Span, operation : String) : Nil
      process = handle.spawn(command[0], command[1])
      done = Channel(::Process::Status?).new(1)
      spawn(name: "jail #{operation}") { done.send(process.wait) rescue done.send(nil) }
      status = select
      when result = done.receive
        result
      when timeout(timeout)
        process.kill(Signal::KILL) rescue nil
        done.receive?
        nil
      end
      process.close rescue nil
      unless status && status.success?
        STDERR.puts "jail service: #{operation} #{handle.name}: #{status ? "exit #{status.exit_code}" : "timeout"}"
        raise Api::Failed.new(operation: operation)
      end
    rescue ex : ::FreeBSD::Jail::Error
      log(operation, handle.name, ex)
      raise Api::Failed.new(operation: operation)
    end

    # Removes the jail and what was set up for it, and reports it.
    private def remove_jail(name : String, reason : String) : Nil
      ::FreeBSD::Jail.find(name, dying: true).try { |handle| handle.remove rescue nil }
      teardown(name)
      announce_gone(name, reason)
    end

    private def teardown(name : String) : Nil
      ::FreeBSD::Mount.unmount(File.join(@policy.root_of(name), "dev"), force: true, busy_timeout: 2.seconds) rescue nil
      ::FreeBSD::Rctl.jail(name).unlimit rescue nil
    end

    private def announce_gone(name : String, reason : String) : Nil
      known = @lock.synchronize { @jails.delete(name) }
      emit_stopped(name, reason) if known
    end

    # Reports a jail that something else removed.
    private def watch(name : String) : Nil
      spawn(name: "jail watch #{name}") do
        loop do
          sleep 1.second
          break unless @lock.synchronize { @jails.includes?(name) }
          next if ::FreeBSD::Jail.find(name)
          teardown(name)
          announce_gone(name, "vanished")
          break
        end
      end
    end

    # Jails that carry the owner mark when the service starts.
    private def adopt_running : Nil
      ::FreeBSD::Jail.all.each do |handle|
        name = handle.name
        next unless @policy.name?(name) && owner_of?(handle)
        @jails << name
        watch(name)
      end
    rescue ex
      log("adopt", "", ex)
    end

    private def log(operation : String, name : String, ex : Exception) : Nil
      STDERR.puts "jail service: #{operation} #{name}: #{ex.class}: #{ex.message}"
    end
  end
end
