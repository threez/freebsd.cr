# Fixture for spec/services/host_launch_spec.cr: starts the host service for
# real as a `Sandbox.define` process (`sandbox false`, unprivileged: the host
# figures need no root) and prints one `key: value` line per check. (The
# daemon launch runs in the spec itself: main of a graph is in capability mode.)
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/services/host"

alias HostLaunch = FreeBSD::Services::Host

FreeBSD::Sandbox.define do
  talks_to :host

  process :host do
    sandbox false # sysctl(2) by MIB, libdevstat and libprocstat do not work in capability mode
    serves HostLaunch::Api, with: HostLaunch::Server, args: {groups: [HostLaunch::Group::Load, HostLaunch::Group::Clock]}
  end
end

# ---- graph ----
host = FreeBSD::Sandbox.host
puts "graph load: #{host.load.one >= 0.0}"
puts "graph uptime: #{host.uptime > 0}"
begin
  host.memory
  puts "graph memory: allowed"
rescue ex : HostLaunch::Api::Denied
  puts "graph memory: denied #{ex.command}"
end
begin
  host.process_usage(Process.pid.to_i32)
  puts "graph process_usage: allowed"
rescue HostLaunch::Api::Denied
  puts "graph process_usage: denied"
end

STDOUT.flush
