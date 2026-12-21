# Fixture for spec/privsep/graph_spec.cr: a three-process privsep graph
# declared with FreeBSD::Sandbox.define.
#
#   main --talks_to--> engine --talks_to--> kms
#
# kms holds a "key" (read through an `open` directive before cap_enter and
# kept in a Privsep::Secret) and uses a Casper service (pwd) of its own.
# Modes (ARGV[0]): "ok" (default), "crash" (engine dies), "evil" (engine
# sends kms garbage, as if compromised), "wait" (print pids, block on stdin;
# used by graph_root_spec to probe ptrace).
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/casper/pwd"

FreeBSD::Privsep.service FixtureKMS do
  rpc sign(key_id : String, data : Bytes), returns: Bytes
  rpc status, returns: String
  rpc pid, returns: Int64
  error KeyNotFound, key_id : String
end

FreeBSD::Privsep.service FixtureEngine do
  rpc render(name : String), returns: String
  rpc crash
  rpc evil
  rpc pids, returns: String
end

class FixtureKMSHandler < FixtureKMS::Handler
  @key : FreeBSD::Privsep::Secret

  def initialize
    @key = FreeBSD::Privsep::Secret.read(FreeBSD::Sandbox::Processes::Kms.keyfile, 4)
  end

  def sign(key_id : String, data : Bytes) : Bytes
    raise FixtureKMS::KeyNotFound.new(key_id: key_id) unless key_id == "k1"
    @key.use { |k| Bytes.new(data.size) { |i| data[i] ^ k[i % k.size] } }
  end

  def pid : Int64
    Process.pid.to_i64
  end

  def status : String
    root = FreeBSD::Casper.pwd?.not_nil!.getpwnam("root").not_nil!.uid
    "process=#{FreeBSD::Privsep.process_name} capmode=#{FreeBSD::Capsicum.sandboxed?} " \
    "traced_off=#{FreeBSD::Privsep.trace_disabled?} root_uid=#{root}"
  end
end

class FixtureEngineHandler < FixtureEngine::Handler
  def render(name : String) : String
    sig = FreeBSD::Sandbox.kms.sign("k1", name.to_slice)
    "render=#{name}:#{sig.hexstring} kms[#{FreeBSD::Sandbox.kms.status}]"
  end

  def crash : Nil
    LibC._exit(3)
  end

  def pids : String
    "engine=#{Process.pid} kms=#{FreeBSD::Sandbox.kms.pid}"
  end

  def evil : Nil
    FreeBSD::Sandbox.kms.edge.call("nope", FreeBSD::Privsep::Codec.encode(FixtureKMS::RpcStatusRequest.new))
  end
end

FreeBSD::Sandbox.define do
  talks_to :engine

  process :engine do
    serves FixtureEngine, with: FixtureEngineHandler
    talks_to :kms, limits: {max_in_flight: 8}
  end

  process :kms do
    serves FixtureKMS, with: FixtureKMSHandler
    pwd { |p| p.limit_users(names: ["root"]) } # ameba:disable Style/VerboseBlock
    open("keyfile", File, rights: [:read, :fstat]) { File.open(ENV["FIXTURE_KEY"]) }
  end
end

puts FreeBSD::Sandbox.engine.render("world")
begin
  FreeBSD::Sandbox.kms
rescue FreeBSD::Privsep::NoEdgeError
  puts "main-no-edge-to-kms"
end
begin
  File.read(ENV["FIXTURE_KEY"])
  puts "main-read-key"
rescue
  puts "main-cannot-read-key"
end
STDOUT.flush

case ARGV[0]?
when "wait"
  puts "pids main=#{Process.pid} #{FreeBSD::Sandbox.engine.pids}"
  puts "ready"
  STDOUT.flush
  STDIN.gets # the spec closes stdin when it is done probing
  puts "done"
when "crash"
  begin
    FreeBSD::Sandbox.engine.crash
  rescue ex
    puts "crash-call-#{ex.class.name.split("::").last}"
    STDOUT.flush
  end
  sleep 2.seconds
  puts "not-reached"
when "evil"
  begin
    FreeBSD::Sandbox.engine.evil
  rescue ex
    puts "evil-call-#{ex.class.name.split("::").last}"
    STDOUT.flush
  end
  sleep 2.seconds
  puts "not-reached"
else
  puts "done"
end
