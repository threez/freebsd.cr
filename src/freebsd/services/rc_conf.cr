# The rc.conf service: edit rc.conf and rc.conf.d of a target through the
# directory descriptors of its `/etc` and `/usr/local/etc`, with allow-lists
# for variables and files, in Capsicum capability mode. See
# `services/rc_conf/README.md`.
#
# ```
# require "freebsd/services/rc_conf"
#
# server = FreeBSD::Services::RcConf::Server.new(etc_fd, variables: ["*_enable"],
#   files: ["/etc/rc.conf", "/etc/rc.conf.d/*"], write: true)
# ```
module FreeBSD::Services::RcConf
end

require "./rc_conf/api"
require "./rc_conf/server"
