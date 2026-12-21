# Runs a command in an ephemeral jail with rctl limits: at most 3 processes
# and 256 MiB resident memory. Needs root and kern.racct.enable=1.
#
#   crystal run -D without_mt examples/rctl/limit_jail.cr
require "../../src/freebsd/jail/all"

spec = FreeBSD::Jail.spec("rctl-demo-#{Process.pid}") do
  path "/"
  ip4 :disable
  limits do
    maxproc 3
    memoryuse "256m"
  end
end

FreeBSD::Jail.with(spec) do |jail|
  puts jail.rctl.rules.join("\n")
  # the fourth process is refused: "sh: cannot fork"
  jail.run("/bin/sh", ["-c", "sleep 1 & sleep 1 & sleep 1 & wait; echo done"],
    output: STDOUT, error: STDOUT)
  puts jail.rctl.usage.select(FreeBSD::Rctl::Resource::Maxproc, FreeBSD::Rctl::Resource::Memoryuse)
end
