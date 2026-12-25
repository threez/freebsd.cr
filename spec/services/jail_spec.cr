require "../spec_helper"
require "../privsep/spec_helper"
require "../../src/freebsd/services/jail"
require "file_utils"

private alias JlSvc = FreeBSD::Services::Jail
private alias JlApi = FreeBSD::Services::Jail::Api

private def jail_policy(root : String = "/usr/local/jails", max_jails : Int32 = 4, owner : String = "crjail") : JlSvc::Policy
  JlSvc::Policy.new(name: /[a-z][a-z0-9\-]{0,30}/, root: JlSvc::Policy.below(root), hostname: /[a-z0-9.\-]{1,100}/,
    owner: owner, interface_description_prefix: "crjail:", cpus: [0, 1], memory_max: "512M", processes_max: 100,
    max_jails: max_jails, params: {"allow.mlock" => /true|false/, "securelevel" => /[0-3]/})
end

private def jail_config(name : String = "web", hostname : String = "web.example.org", interface : String = "",
                        cpus : String = "", memory : String = "", processes : Int32 = 0,
                        params : Array(String) = [] of String) : JlSvc::Config
  JlSvc::Config.new(name, hostname, interface, cpus, memory, processes, params)
end

private def jail_client(server : JlSvc::Server) : JlApi::Client
  a, b = seqpacket_pair
  limits = FreeBSD::Privsep::Limits.new(error_budget: 1000, error_rate: 1000)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "jail", limits: limits, dispatcher: server).start
  JlApi::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "jail", local: "main", limits: limits).start)
end

{% if flag?(:freebsd) %}
  # A jail root with a static sh from /rescue and an rc that leave marks.
  private def with_jail_tree(&)
    base = "/usr/local/crjail-#{Process.pid}-#{Random.rand(100_000)}"
    root = "#{base}/web"
    Dir.mkdir_p("#{root}/dev")
    Dir.mkdir_p("#{root}/bin")
    Dir.mkdir_p("#{root}/etc")
    File.copy("/rescue/sh", "#{root}/bin/sh")
    File.chmod("#{root}/bin/sh", 0o755)
    File.write("#{root}/etc/rc", ": > /started\n")
    File.write("#{root}/etc/rc.shutdown", ": > /stopped\n")
    begin
      yield base, root
    ensure
      ::FreeBSD::Mount.unmount("#{root}/dev", force: true) rescue nil
      FileUtils.rm_rf(base)
    end
  end
{% end %}

# Test-only access to what the handler keeps private.
class FreeBSD::Services::Jail::Server
  def try_know(name : String)
    @jails << name
  end

  def try_report(rule : FreeBSD::Rctl::Rule)
    report_limit(rule)
  end

  def try_unmount(path : String)
    unmount_devfs(path)
  end
end

describe FreeBSD::Services::Jail do
  describe JlSvc::Policy do
    it "validates the configuration" do
      expect_raises(ArgumentError) { JlSvc::Policy.below("jails") }
      expect_raises(ArgumentError) { JlSvc::Policy.new(memory_max: "lots") }
      expect_raises(ArgumentError) { JlSvc::Policy.new(owner: "a b") }
      expect_raises(ArgumentError) { JlSvc::Policy.new(max_jails: -1) }
      expect_raises(ArgumentError) { JlSvc::Policy.new(enforce_statfs: 3) }
      expect_raises(ArgumentError) { JlSvc::Policy.new(params: {"path" => /.*/}) }
      expect_raises(ArgumentError) { JlSvc::Policy.new(params: {"meta.owner" => /.*/}) }
      expect_raises(ArgumentError) { JlSvc::Policy.new(params: {"Bad Name" => /.*/}) }
    end

    it "denies everything by default" do
      expect_raises(JlApi::Invalid) { JlSvc::Policy.new.check!(jail_config) }.reason.should eq("the jail service is not configured")
    end

    it "checks names, host names, epairs, cpus, memory and processes" do
      policy = jail_policy
      checked = policy.check!(jail_config(cpus: "0-1", memory: "256M", processes: 50, interface: "epair3b"))
      checked.root.should eq("/usr/local/jails/web")
      checked.cpus.should eq([0, 1])
      checked.memory.should eq(256_u64 << 20)
      checked.processes.should eq(50)
      checked.interface.should eq("epair3b")
      defaults = policy.check!(jail_config)
      {defaults.memory, defaults.processes, defaults.cpus, defaults.interface}.should eq({512_u64 << 20, 100, nil, nil})

      ["", "Web", "web/../x", "1web", "a" * 65, "web "].each do |bad|
        expect_raises(JlApi::Invalid) { policy.check!(jail_config(name: bad)) }.reason.should eq("invalid jail name")
      end
      ["", "Web.Example", "a b", "a" * 256].each do |bad|
        expect_raises(JlApi::Invalid) { policy.check!(jail_config(hostname: bad)) }.reason.should eq("invalid host name")
      end
      ["epair3a", "tap0", "epair3b; reboot", "epair"].each do |bad|
        expect_raises(JlApi::Invalid) { policy.check!(jail_config(interface: bad)) }.reason.should eq("invalid interface name")
      end
      expect_raises(JlApi::Invalid) { policy.check!(jail_config(cpus: "0-3")) }.reason.should eq("cpus not allowed")
      expect_raises(JlApi::Invalid) { policy.check!(jail_config(cpus: "x")) }.reason.should eq("invalid cpu list")
      expect_raises(JlApi::Invalid) { policy.check!(jail_config(memory: "1G")) }.reason.should start_with("memory above")
      expect_raises(JlApi::Invalid) { policy.check!(jail_config(memory: "-1")) }.reason.should eq("invalid memory size")
      expect_raises(JlApi::Invalid) { policy.check!(jail_config(processes: 101)) }.reason.should start_with("processes out of range")
      expect_raises(JlApi::Invalid) { policy.check!(jail_config(processes: -1)) }.reason.should start_with("processes out of range")
    end

    it "only allows listed parameters with matching values" do
      policy = jail_policy
      policy.check!(jail_config(params: ["allow.mlock=true", "securelevel=2"])).params.should eq([{"allow.mlock", "true"}, {"securelevel", "2"}])
      [["path=/"], ["allow.raw_sockets=true"], ["allow.mlock"], ["allow.mlock=yes"], ["allow.mlock=true\n"],
       ["allow.mlock=true", "allow.mlock=false"], ["meta.owner=x"], ["vnet=inherit"], ["securelevel=-1"]].each do |bad|
        expect_raises(JlApi::Invalid) { policy.check!(jail_config(params: bad)) }
      end
      expect_raises(JlApi::Invalid) { policy.check!(jail_config(params: ["allow.mlock=true"] * 33)) }.reason.should start_with("too many")
    end

    it "parses sizes and cpu lists" do
      JlSvc::Policy.parse_size?("2G").should eq(2_u64 << 30)
      JlSvc::Policy.parse_size?("0").should be_nil
      JlSvc::Policy.parse_size?("1x").should be_nil
      JlSvc::Policy.parse_cpus?("0-2,5,1").should eq([0, 1, 2, 5])
      ["", "1-", "-1", "3-1", "1,,2", "0-100000"].each { |bad| JlSvc::Policy.parse_cpus?(bad).should be_nil }
    end
  end

  describe JlSvc::Server do
    it_on_capsicum "refuses everything while unconfigured" do
      with_trap_capture do |traps|
        client = jail_client(JlSvc::Server.new)
        expect_raises(JlApi::Invalid) { client.create(jail_config) }
        expect_raises(JlApi::Invalid) { client.start("web") }
        expect_raises(JlApi::Invalid) { client.remove("web") }
        expect_raises(JlApi::Invalid) { client.running }
        traps.none?.should be_true
      end
    end

    it_on_capsicum "refuses a root that does not exist or is not trusted, before touching anything" do
      with_trap_capture do |_traps|
        client = jail_client(JlSvc::Server.new(jail_policy("/nonexistent/jails")))
        expect_raises(JlApi::Invalid) { client.create(jail_config) }.reason.should start_with("the root of the jail is not usable")
        client.running.should be_empty
      end
    end

    it_on_capsicum "reports a limit only for its own jails, and not more often than the interval" do
      with_trap_capture do |_traps|
        server = JlSvc::Server.new(jail_policy)
        client = jail_client(server)
        events = Channel(Tuple(String, String, Int64)).new(8)
        client.on_limit { |name, resource, amount| events.send({name, resource, amount}) }
        server.try_know("web")
        {"jail:other:maxproc:devctl=5", "user:0:maxproc:devctl=5", "jail:web:openfiles:devctl=5",
         "jail:web:maxproc:devctl=19", "jail:web:maxproc:devctl=19", "jail:web:memoryuse:devctl=1048576"}.each do |rule|
          server.try_report(FreeBSD::Rctl::Rule.parse(rule))
        end
        events.receive.should eq({"web", "processes", 20_i64})
        events.receive.should eq({"web", "memory", 1048576_i64})
        select
        when extra = events.receive
          fail "unexpected #{extra}"
        when timeout(100.milliseconds)
        end
      end
    end

    it_on_capsicum "does not touch a jail it did not create" do
      with_trap_capture do |_traps|
        client = jail_client(JlSvc::Server.new(jail_policy))
        expect_raises(JlApi::Invalid) { client.start("web") }.reason.should eq("no such jail")
        expect_raises(JlApi::Invalid) { client.usage("web") }.reason.should eq("no such jail")
        expect_raises(JlApi::Invalid) { client.stop("web", 601) }
        client.remove("web") # nothing to remove: not an error
      end
    end
  end

  {% if flag?(:freebsd) %}
    describe "as root" do
      it "creates, starts, stops and removes a jail, and takes it over after a restart" do
        next unless LibC.getuid == 0
        with_jail_tree do |base, root|
          policy = jail_policy(base)
          server = JlSvc::Server.new(policy)
          client = jail_client(server)
          events = Channel(Tuple(String, String)).new(8)
          client.on_stopped { |name, reason| events.send({name, reason}) }

          expect_raises(JlApi::Invalid) { client.create(jail_config(interface: "epair0b")) }
          client.create(jail_config(cpus: "0", memory: "128M", processes: 20, params: ["allow.mlock=false"]))
          expect_raises(JlApi::Invalid) { client.create(jail_config) }.reason.should eq("web already exists")

          handle = FreeBSD::Jail.find!("web")
          handle["meta.owner"].should eq("crjail")
          handle.hostname.should eq("web.example.org")
          handle.path.should eq(root)
          handle["children.max"].should eq("0")
          FreeBSD::Mount.find("#{root}/dev").try(&.type).should eq("devfs")
          client.running.map(&.name).should eq(["web"])
          client.usage("web").processes.should be >= 0

          # a second service instance takes the jail over
          client2 = jail_client(JlSvc::Server.new(policy))
          client2.running.map(&.name).should eq(["web"])

          client.start("web")
          File.exists?("#{root}/started").should be_true
          client.stop("web", 30)
          File.exists?("#{root}/stopped").should be_true
          FreeBSD::Jail.find("web", dying: false).should be_nil
          FreeBSD::Mount.find("#{root}/dev").try(&.type).should_not eq("devfs")
          events.receive.should eq({"web", "removed"})
          client.running.should be_empty
        end
      end

      it "reports the jail that reaches its limits, and an adopted one without devctl rules too" do
        next unless LibC.getuid == 0
        next unless FreeBSD::Rctl.enabled? && FreeBSD::Devd.running?
        with_jail_tree do |base, root|
          FreeBSD::Jail.find("web").should be_nil
          File.copy("/rescue/dd", "#{root}/bin/dd")
          File.chmod("#{root}/bin/dd", 0o755)
          File.copy("/rescue/sleep", "#{root}/bin/sleep")
          File.chmod("#{root}/bin/sleep", 0o755)
          File.write("#{root}/etc/rc", <<-SH)
            /bin/dd if=/dev/zero of=/dev/null bs=64m count=300 &
            for i in 1 2 3 4 5 6 7 8 9 10; do /bin/sleep 3 & done
            wait
            :
            SH
          events = Channel(Tuple(String, String, Int64)).new(8)
          next_event = -> do
            select
            when event = events.receive
              event
            when timeout(20.seconds)
              fail "no limit event"
            end
          end
          policy = jail_policy(base)
          client = jail_client(JlSvc::Server.new(policy))
          client.on_limit { |name, resource, amount| events.send({name, resource, amount}) }
          client.create(jail_config(memory: "16M", processes: 6))
          rules = FreeBSD::Rctl.rules(FreeBSD::Rctl.jail("web")).map(&.to_s).sort!
          rules.size.should eq(4)
          client.start("web") rescue nil # the shell gives up when it cannot fork
          [next_event.call, next_event.call].sort!.should eq([{"web", "memory", 16_i64 << 20}, {"web", "processes", 6_i64}])

          # as an older version left it: the next service adds what is missing
          FreeBSD::Rctl.rules(FreeBSD::Rctl.jail("web")).each do |rule|
            FreeBSD::Rctl.remove(rule) if rule.action == FreeBSD::Rctl::Action::DEVCTL
          end
          JlSvc::Server.new(policy)
          FreeBSD::Rctl.rules(FreeBSD::Rctl.jail("web")).map(&.to_s).sort!.should eq(rules)
          client.remove("web")
          FreeBSD::Rctl.rules(FreeBSD::Rctl.jail("web")).should be_empty
        ensure
          FreeBSD::Jail.find("web").try(&.remove)
          FreeBSD::Rctl.jail("web").unlimit rescue nil
        end
      end

      it "unmounts only a devfs, never what a symlink at dev points to" do
        next unless LibC.getuid == 0
        with_jail_tree do |base, root|
          server = JlSvc::Server.new(jail_policy(base))
          target = "#{base}/host"
          Dir.mkdir(target)
          FreeBSD::Mount.tmpfs(target)
          begin
            Dir.delete("#{root}/dev")
            File.symlink(target, "#{root}/dev")
            server.try_unmount("#{root}/dev")
            FreeBSD::Mount.mounted?(target).should be_true
            server.try_unmount(target) # not a devfs
            FreeBSD::Mount.mounted?(target).should be_true
          ensure
            FreeBSD::Mount.unmount(target, force: true)
            File.delete?("#{root}/dev")
          end
        end
      end

      it "moves the epair of the jail into its vnet and refuses one that is not described for it" do
        next unless LibC.getuid == 0
        with_jail_tree do |base, _root|
          host, jail_side = FreeBSD::Net.epair
          begin
            client = jail_client(JlSvc::Server.new(jail_policy(base)))
            expect_raises(JlApi::Invalid) { client.create(jail_config(interface: jail_side.name)) }.reason.should eq("#{jail_side.name} is not the epair of web")
            jail_side.update { description "crjail:other" }
            expect_raises(JlApi::Invalid) { client.create(jail_config(interface: jail_side.name)) }
            jail_side.update { description "crjail:web" }
            client.create(jail_config(interface: jail_side.name))
            FreeBSD::Jail.find!("web")["vnet"].should eq("new")
            FreeBSD::Net.interface?(jail_side.name).should be_nil # now in the jail's vnet
            client.remove("web")
          ensure
            host.destroy rescue nil
          end
        end
      end

      it "leaves a foreign jail alone and reports one that vanished" do
        next unless LibC.getuid == 0
        with_jail_tree do |base, _root|
          policy = jail_policy(base)
          foreign = FreeBSD::Jail.create({"name" => "crforeign", "path" => "/", "persist" => true})
          begin
            client = jail_client(JlSvc::Server.new(policy))
            expect_raises(JlApi::Invalid) { client.remove("crforeign") }.reason.should eq("no such jail")
            FreeBSD::Jail.find("crforeign").should_not be_nil

            events = Channel(Tuple(String, String)).new(8)
            client.on_stopped { |name, reason| events.send({name, reason}) }
            client.create(jail_config)
            FreeBSD::Jail.find!("web").remove
            select
            when event = events.receive
              event.should eq({"web", "vanished"})
            when timeout(10.seconds)
              fail "no stopped event"
            end
          ensure
            FreeBSD::Jail.find("crforeign").try(&.remove)
          end
        end
      end
    end
  {% end %}
end
