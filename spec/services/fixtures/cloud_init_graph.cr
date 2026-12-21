# Fixture for spec/services/launch_spec.cr: the cloud-init service as a
# process of a `Sandbox.define` graph (Capsicum capability mode). The client
# (main, also sandboxed) holds the clone as a `directory` and sends the
# descriptor.
#
#   CLONE_DIR - a directory tree to re-arm (etc/ssh/ssh_host_*, ...)
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/services/cloud_init"

FreeBSD::Sandbox.define do
  talks_to :seed
  directory clone, ENV["CLONE_DIR"], rights: FreeBSD::Services::CloudInit.rearm_rights, exact_rights: true

  process :seed do
    serves FreeBSD::Services::CloudInit::Api,
      with: -> { FreeBSD::Services::CloudInit::Server.new(allow_seed: true, allow_rearm: true) }
  end
end

seed = FreeBSD::Sandbox.seed

meta = FreeBSD::CloudInit::MetaData.new("iid-launch", local_hostname: "vm-launch")
data = FreeBSD::CloudInit::UserData.new
data.hostname = "vm-launch"
fd = seed.build_seed(FreeBSD::Services::CloudInit::Records::Meta.from(meta),
  FreeBSD::Services::CloudInit::Records::UserData.from(data), nil)
image = IO::Memory.new
IO.copy(fd, image)
fd.close
puts "iso bytes=#{image.size} magic=#{String.new(image.to_slice[16 * 2048 + 1, 5])}"

# A plaintext password is the service's policy, not the client's choice.
bad = FreeBSD::CloudInit::UserData.new
user = FreeBSD::CloudInit::User.new("admin")
user.plain_text_passwd = "hunter2"
bad.users << user
begin
  seed.build_seed(FreeBSD::Services::CloudInit::Records::Meta.from(meta),
    FreeBSD::Services::CloudInit::Records::UserData.from(bad), nil).close
  puts "plaintext: ALLOWED"
rescue FreeBSD::Services::CloudInit::Api::PlaintextPassword
  puts "plaintext: refused"
end

# hostid is not enabled in this configuration.
clone = IO::FileDescriptor.new(FreeBSD::Sandbox.clone.fd, close_on_finalize: false)
begin
  seed.rearm(clone, true, true, true, true)
  puts "hostid: ALLOWED"
rescue ex : FreeBSD::Services::CloudInit::Api::Denied
  puts "hostid: denied #{ex.what}"
end
result = seed.rearm(clone, true, true, true, false)
puts "rearm keys=#{result.host_keys.sort.join(",")} firstboot=#{result.firstboot}"
puts "done"
