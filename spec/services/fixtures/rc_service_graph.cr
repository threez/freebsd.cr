# Fixture for spec/services/launch_spec.cr: the rc service control
# service as a privileged process (`sandbox false`) of a `Sandbox.define`
# graph. It keeps the uid it was started with (not root in the spec), so the
# handler is configured to need no privilege: `status` of a real script.
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/services/rc_service"

FreeBSD::Sandbox.define do
  talks_to :rc

  process :rc do
    sandbox false
    serves FreeBSD::Services::RcService::Api,
      with: FreeBSD::Services::RcService::Server,
      args: {services: ["cron", "no-such-service-xyz"], actions: ["status"]}
  end
end

rc = FreeBSD::Sandbox.rc
begin
  rc.start("cron", false)
  puts "start: ALLOWED"
rescue ex : FreeBSD::Services::RcService::Api::Denied
  puts "start: denied #{ex.what} #{ex.name}"
end
begin
  rc.status("sshd")
  puts "sshd: ALLOWED"
rescue ex : FreeBSD::Services::RcService::Api::Denied
  puts "sshd: denied #{ex.what} #{ex.name}"
end
begin
  rc.status("no-such-service-xyz")
rescue FreeBSD::Services::RcService::Api::NotFound
  puts "missing: not found"
end
outcome = rc.status("cron")
puts "status: exit=#{[0, 1].includes?(outcome.exit_status)} output=#{!outcome.output.empty?}"
rc.limit(FreeBSD::Privsep::NameList.new(["no-such-service-xyz"]))
begin
  rc.status("cron")
  puts "limit: ALLOWED"
rescue FreeBSD::Services::RcService::Api::Denied
  puts "limit: denied"
end
begin
  rc.limit(FreeBSD::Privsep::NameList.new(["no-such-service-xyz", "cron"]))
  puts "widen: ALLOWED"
rescue FreeBSD::Services::RcService::Api::NotCapable
  puts "widen: refused"
end
puts "done"
