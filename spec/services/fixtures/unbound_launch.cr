# Fixture for spec/services/unbound_launch_spec.cr: the unbound service as a
# sandboxed (Capsicum) `Sandbox.define` process holding two directory
# descriptors (the control socket's directory and the conf.d directory),
# driven by main.
#
# Environment: CTL_DIR (directory of the control socket, which the spec's
# fake unbound listens on, named `ctl`), CONF_DIR (the persist directory).
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/services/unbound"

alias LaunchUnbound = FreeBSD::Services::Unbound

# `status` reports what the process can do instead of unbound's answer.
class UnboundLaunchServer < LaunchUnbound::Server
  def status : LaunchUnbound::StatusInfo
    opened = begin
      File.open("/etc/passwd") { true }
    rescue File::Error
      false
    end
    LaunchUnbound::StatusInfo.new("capmode=#{FreeBSD::Capsicum.sandboxed?} path_open=#{opened}", nil, true,
      {} of String => String)
  end
end

FreeBSD::Sandbox.define do
  sandbox false # main is the test driver
  talks_to :unbound

  process :unbound do
    directory "ctl", ENV["CTL_DIR"], rights: [:connectat]
    # What `SafeFS.replace_file` and `unlinkat` need in the conf.d directory.
    directory "conf", ENV["CONF_DIR"], rights: [:create, :read, :write, :fchmod, :fsync, :unlinkat,
                                                :renameat_source, :renameat_target]
    serves LaunchUnbound::Api, with: -> {
      UnboundLaunchServer.new(
        FreeBSD::Unbound::Control.at(FreeBSD::Sandbox::Processes::Unbound.ctl.fd, "ctl"),
        zones: ["lab.example"], record_types: ["A", "TXT"],
        persist_dir: FreeBSD::Sandbox::Processes::Unbound.conf, status: true, reload: true)
    }
  end
end

client = FreeBSD::Sandbox.unbound
puts "status: #{client.status.version}"
client.local_zone("lab.example", "static")
client.local_data(LaunchUnbound::RecordData.new("web.lab.example", 300_u32, "A", "10.0.0.5"))
puts "list: #{client.list_local_data.map(&.name).join(",")}"
puts "persist: #{client.persist("lab.example")} #{client.persist("lab.example")}"
client.reload

begin
  client.local_data(LaunchUnbound::RecordData.new("web.other.example", 300_u32, "A", "10.0.0.5"))
  puts "denied: no"
rescue ex : LaunchUnbound::Api::Denied
  puts "denied: #{ex.command} #{ex.what}"
end
puts "unpersist: #{client.unpersist("lab.example")}"
