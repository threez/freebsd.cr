# Fixture for spec/services/launch_spec.cr: the rc.conf service as a
# process of a `Sandbox.define` graph. The target's `/etc` is a `directory`
# directive opened before `cap_enter` with exactly the rights the service
# needs.
#
#   TARGET_ETC - the directory standing for the target's /etc
require "../../../src/freebsd/sandbox"
require "../../../src/freebsd/services/rc_conf"

FreeBSD::Sandbox.define do
  talks_to :conf

  process :conf do
    directory etc, ENV["TARGET_ETC"],
      rights: FreeBSD::Services::RcConf.directory_rights(true), exact_rights: true
    serves FreeBSD::Services::RcConf::Api, with: -> {
      FreeBSD::Services::RcConf::Server.from(FreeBSD::Sandbox::Processes::Conf.etc,
        variables: ["*_enable", "hostname"], files: ["/etc/rc.conf", "/etc/rc.conf.d/*"], write: true)
    }
  end
end

conf = FreeBSD::Sandbox.conf
puts "hostname=#{conf.get("hostname", nil)}"
puts "set=#{conf.set("sshd_enable", "YES", nil, nil)}"
puts "enabled=#{conf.enabled("sshd")}"
puts "set-d=#{conf.set("nginx_enable", "YES", nil, "nginx")}"
begin
  conf.set("kern_securelevel", "3", nil, nil)
  puts "denied: ALLOWED"
rescue ex : FreeBSD::Services::RcConf::Api::Denied
  puts "denied: #{ex.what} #{ex.name}"
end
begin
  conf.get("hostname", "/etc/passwd")
  puts "file: ALLOWED"
rescue ex : FreeBSD::Services::RcConf::Api::Denied
  puts "file: denied #{ex.name}"
end
conf.limit_variables(FreeBSD::Privsep::NameList.new(["hostname"]))
begin
  conf.set("sshd_enable", "NO", nil, nil)
  puts "limit: ALLOWED"
rescue FreeBSD::Services::RcConf::Api::Denied
  puts "limit: denied"
end
begin
  conf.limit_variables(FreeBSD::Privsep::NameList.new(["hostname", "sshd_enable"]))
  puts "widen: ALLOWED"
rescue FreeBSD::Services::RcConf::Api::NotCapable
  puts "widen: refused"
end
puts "done"
