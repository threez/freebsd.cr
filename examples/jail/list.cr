# Lists all jails visible to this process, like `jls`.
#
#   crystal run examples/jail/list.cr
require "../../src/freebsd/jail/all"

printf("%6s  %-20s %-30s %s\n", "JID", "NAME", "HOSTNAME", "PATH")
FreeBSD::Jail.all.each do |jail|
  values = jail.get("name", "host.hostname", "path")
  printf("%6d  %-20s %-30s %s\n", jail.jid, values["name"], values["host.hostname"], values["path"])
end
