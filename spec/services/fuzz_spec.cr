require "../fuzz_support"
require "file_utils"
require "../../src/freebsd/services"
require "./sqlite_support"

# Fuzzes `dispatch` of every service handler: random, mutated and hostile
# payloads (see spec/fuzz_support.cr). The contract: an `Outcome` or a
# `ProtocolError`, nothing else, no hang, no leaked descriptor.
#
# The handlers get narrow policies that admit only names that do not exist, so
# a request that passes validation still finds nothing to act on. The services
# that act on pf, interfaces and rc scripts run as root only with FUZZ_ROOT=1.
private alias Sv = FreeBSD::Services

# A package backend that knows nothing and installs nothing.
private class FuzzPkgBackend < Sv::Pkg::Backend
  def enabled_repositories : Array(String)
    ["FreeBSD"]
  end

  def installed(names : Array(String)) : Array(String)
    [] of String
  end

  def ensure(names : Array(String), update : Bool, &_on_progress : Sv::Pkg::Progress ->) : Array(String)
    [] of String
  end

  def update_catalog(&_on_progress : Sv::Pkg::Progress ->) : Nil
  end
end

private def fuzz_dir(base : String, path : String) : IO::FileDescriptor
  full = File.join(base, path)
  Dir.mkdir_p(full)
  File.open(full)
end

private def check(name : String, signature : String, handler : FreeBSD::Privsep::Dispatcher, skip : Array(String) = [] of String,
                  cleanup : Proc(Nil)? = nil) : Nil
  findings = Fuzz.run(name, signature, handler, skip: skip, cleanup: cleanup)
  fail "#{findings.size} contract violation(s):\n#{Fuzz.report(findings)}" unless findings.empty?
end

# Some jails make libmemstat spin forever (`vmstat -z` too), and a C call that
# never returns cannot be timed out: ask for memory_zones only when vmstat ends.
# What a client's disconnect does: the console keeps the descriptors of an
# attached capture until it is forgotten or the edge closes.
class FreeBSD::Services::Console::Server
  def fuzz_release(edge : FreeBSD::Privsep::Edge) : Nil
    on_edge_closed(edge)
  end
end

private def zones_usable? : Bool
  Process.run("/usr/bin/timeout", ["10", "/usr/bin/vmstat", "-z"], output: Process::Redirect::Close, error: Process::Redirect::Close).success?
end

describe "service interfaces under fuzzing" do
  it_on_capsicum "zfs" do
    # libzfs opens its process-wide handle (two descriptors) on first use
    FreeBSD::ZFS.exists?("fuzzpool") rescue nil
    policy = Sv::Zfs::Policy.new(prefix: "fuzzpool/vm", max_volume_size: "10G", max_datasets: 3,
      operations: Sv::Zfs::Policy::ALL_OPERATIONS + Sv::Zfs::Policy::SNAPSHOT_OPERATIONS + [Sv::Zfs::Policy::Op::Adopt])
    check("zfs", Sv::Zfs::Api::API_SIGNATURE, Sv::Zfs::Server.new(policy))
  end

  it_on_capsicum "zfs, unconfigured" do
    check("zfs-unconfigured", Sv::Zfs::Api::API_SIGNATURE, Sv::Zfs::Server.new)
  end

  it_on_capsicum "pkg" do
    policy = Sv::Pkg::Policy.new(names: ["curl", "py3*"], repositories: ["FreeBSD"], max_packages: 3,
      operations: Sv::Pkg::Policy::ALL_OPERATIONS)
    check("pkg", Sv::Pkg::Api::API_SIGNATURE, Sv::Pkg::Server.new(policy, FuzzPkgBackend.new))
  end

  it_on_capsicum "host" do
    server = Sv::Host::Server.new(groups: Sv::Host::Group.values, pids: [Process.pid], uids: [LibC.getuid.to_i])
    check("host", Sv::Host::Api::API_SIGNATURE, server, skip: zones_usable? ? [] of String : ["memory_zones"])
  end

  it_on_capsicum "console" do
    server = Sv::Console::Server.new(Sv::Console::Policy.new(max_consoles: 4))
    edge = FreeBSD::Privsep::Edge.new(UNIXSocket.pair(Socket::Type::SEQPACKET)[0], peer: "fuzz", local: "console")
    check("console", Sv::Console::Api::API_SIGNATURE, server, cleanup: -> { server.fuzz_release(edge) })
  end

  it_on_capsicum "archive" do
    server = Sv::Archive::Server.new(filters: ["xz"], max_entries: 100, max_entry_bytes: 1_u64 << 20, max_total_bytes: 8_u64 << 20)
    check("archive", Sv::Archive::Api::API_SIGNATURE, server)
  end

  it_on_capsicum "cloud_init" do
    check("cloud_init", Sv::CloudInit::Api::API_SIGNATURE, Sv::CloudInit::Server.new(allow_seed: true))
  end

  it_on_capsicum "release" do
    server = Sv::Release::Server.new(mirrors: ["https://127.0.0.1:1"], versions: /15\.\d+/, branches: ["RELEASE"],
      max_bytes: 1_i64 << 20, timeout: 2.seconds, deadline: 5.seconds)
    check("release", Sv::Release::Api::API_SIGNATURE, server)
  end

  it_on_capsicum "rc_conf" do
    base = File.tempname("fuzz-rcconf")
    etc = fuzz_dir(base, "etc")
    local = fuzz_dir(base, "usr/local/etc")
    begin
      server = Sv::RcConf::Server.new(etc, local, variables: ["*_enable", "hostname", "ifconfig_*"],
        files: ["/etc/rc.conf", "/etc/rc.conf.d/*", "/usr/local/etc/rc.conf.d/*"], write: true, max_value: 256)
      check("rc_conf", Sv::RcConf::Api::API_SIGNATURE, server)
    ensure
      server.try(&.close)
      etc.close
      local.close
      FileUtils.rm_rf(base)
    end
  end

  it_on_capsicum "unbound" do
    base = File.tempname("fuzz-unbound")
    persist = fuzz_dir(base, "conf.d")
    begin
      server = Sv::Unbound::Server.new(FreeBSD::Unbound::Control.new(File.join(base, "no-such-socket")), zones: ["lab.example"],
        record_types: %w[A AAAA TXT CNAME], persist_dir: persist, status: true, reload: true)
      check("unbound", Sv::Unbound::Api::API_SIGNATURE, server)
    ensure
      persist.close
      FileUtils.rm_rf(base)
    end
  end

  it_on_capsicum "rc_service (read-only status)" do
    next unless Fuzz.allow_root_effects?
    server = Sv::RcService::Server.new(services: ["fuzz-*", "nonexistent*"], actions: ["status"])
    check("rc_service", Sv::RcService::Api::API_SIGNATURE, server)
  end

  it_on_capsicum "pf" do
    next unless Fuzz.allow_root_effects?
    policy = Sv::PF::Policy.new(anchor: "fuzzpf", uplink: "em0", bridge: "vmswitch", network: "10.77.0.0/24",
      gateway: "10.77.0.1", max_forwards: 3, guest_taps: /tap\d+/, max_guests: 2)
    check("pf", Sv::PF::Api::API_SIGNATURE, Sv::PF::Server.new(policy))
  end

  it_on_capsicum "switch" do
    next unless Fuzz.allow_root_effects?
    policy = Sv::Switch::Policy.new(bridge: "fuzzsw0", address: nil, description_prefix: "fuzz:",
      owner: /[a-z][a-z0-9-]{0,20}/, max_taps: 2, modules: [] of String, sysctls: {} of String => Int32,
      tap: /\Atap\d+\z/)
    check("switch", Sv::Switch::Api::API_SIGNATURE, Sv::Switch::Server.new(policy))
  end

  it_on_capsicum "mount" do
    policy = Sv::Mount::Policy.new(source_prefixes: ["/nonexistent-fuzz/src"], target_prefixes: ["/nonexistent-fuzz/jails"],
      types: %w[nullfs linprocfs linsysfs devfs fdescfs tmpfs], max_mounts: 4, linux: true)
    check("mount", Sv::Mount::Api::API_SIGNATURE, Sv::Mount::Server.new(policy))
  end

  it_on_capsicum "files" do
    rule = Sv::Files::Rule.new(/etc\/[a-z]+\.conf/, [0o644], [{0, 0}], 4096, true)
    policy = Sv::Files::Policy.new(["/nonexistent-fuzz/jails"], [rule])
    check("files", Sv::Files::Api::API_SIGNATURE, Sv::Files::Server.new(policy))
  end

  it_on_capsicum "accounts" do
    policy = Sv::Accounts::Policy.new(root_prefixes: ["/nonexistent-fuzz/jails"], user_names: /app[0-9]*/, group_names: /app[0-9]*/,
      uids: 2000..2999, gids: 2000..2999, homes: /\/home\/[a-z0-9]+/, shells: ["/bin/sh"], login_classes: ["default"])
    check("accounts", Sv::Accounts::Api::API_SIGNATURE, Sv::Accounts::Server.new(policy))
  end

  it_on_capsicum "jail" do
    policy = Sv::Jail::Policy.new(name: /[a-z][a-z0-9\-]{0,30}/, root: Sv::Jail::Policy.below("/nonexistent-fuzz/jails"),
      hostname: /[a-z0-9.\-]{1,100}/, owner: "fuzz", interface_description_prefix: "fuzz:", cpus: [0, 1],
      memory_max: "1G", processes_max: 100, max_jails: 2, params: {"allow.mlock" => /true|false/})
    check("jail", Sv::Jail::Api::API_SIGNATURE, Sv::Jail::Server.new(policy))
  end

  it_on_capsicum "zfs_filesystem" do
    policy = Sv::ZfsFilesystem::Policy.new(prefix: "fuzzpool/jails", templates: "fuzzpool/templates", trash: "fuzzpool/trash",
      name: /[a-z][a-z0-9\-]{0,30}/, max_quota: "10G", max_datasets: 3)
    check("zfs_filesystem", Sv::ZfsFilesystem::Api::API_SIGNATURE, Sv::ZfsFilesystem::Server.new(policy))
  end

  it_on_capsicum "bhyve" do
    next unless Fuzz.allow_root_effects?
    seed = File.tempname("fuzz-seed")
    Dir.mkdir_p(seed, 0o700)
    begin
      policy = Sv::Bhyve::Policy.new(name: /[a-z][a-z0-9-]{0,30}/, disk: Sv::Bhyve::Policy.zvol("fuzzpool/vm"),
        bridge: "fuzzsw0", tap_description_prefix: "fuzz:", cpus: 1..4, memory_min: "128M", memory_max: "1G",
        max_guests: 2, seed_dir: seed, shutdown_timeout: 2.seconds)
      check("bhyve", Sv::Bhyve::Api::API_SIGNATURE, Sv::Bhyve::Server.new(policy))
    ensure
      FileUtils.rm_rf(seed)
    end
  end

  it_on_capsicum "sqlite" do
    SqliteSpecSupport.with_env do |env, client|
      # one session on a real edge: the handler is per client
      _, edge = SqliteSpecSupport.connect(Sv::Sqlite::Server.new(env.server.core))
      _ = client
      server = Sv::Sqlite::Server.new(env.server.core)
      server.attach(edge)
      check("sqlite", Sv::Sqlite::Api::API_SIGNATURE, server)
    end
  end
end
