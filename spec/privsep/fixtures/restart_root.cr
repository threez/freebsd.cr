# Fixture for spec/privsep/restart_spec.cr (root only): main drops to an
# unprivileged user and is sandboxed, yet the restartable web process is
# started again with root's rights (it opens a root-only file and chroots
# before its own privilege drop), because the spawner holds them.
require "../../../src/freebsd/sandbox"

FreeBSD::Privsep.service RootControl do
  rpc hello(uid : Int64, opened : Bool), returns: Int32
end

class RootControlHandler < RootControl::Handler
  getter seen = Channel(String).new(8)
  @attempts = 0

  def hello(uid : Int64, opened : Bool) : Int32
    @attempts += 1
    @seen.send("attempt=#{@attempts} uid=#{uid} opened=#{opened}")
    @attempts
  end
end

HANDLER = RootControlHandler.new

FreeBSD::Sandbox.define do
  user "nobody"
  serves RootControl, with: -> { HANDLER }

  process :web, restart: :on_failure, backoff: 50.milliseconds..200.milliseconds do
    talks_to :main
    open("key", File, rights: [:read, :fstat]) { File.open(ENV["FIXTURE_KEY"]) }
    user "nobody", chroot: "/var/empty"
    run do
      attempt = FreeBSD::Sandbox.main.hello(LibC.getuid.to_i64, FreeBSD::Sandbox::Processes::Web.key.gets(1) == "k")
      LibC._exit(3) if attempt == 1
      sleep
    end
  end
end

puts HANDLER.seen.receive
puts HANDLER.seen.receive
puts "main uid=#{LibC.getuid} capmode=#{FreeBSD::Capsicum.sandboxed?}"
STDOUT.flush
LibC._exit(0)
