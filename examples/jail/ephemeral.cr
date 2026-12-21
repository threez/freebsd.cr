# Runs a command in a throw-away jail that disappears (with every process in
# it) when the block ends. Must run as root on FreeBSD 15.
#
#   crystal run -D without_mt examples/jail/ephemeral.cr -- uname -a
require "../../src/freebsd/jail/all"

command = ARGV.empty? ? ["hostname"] : ARGV

spec = FreeBSD::Jail.spec("ephemeral_#{Process.pid}") do
  path "/"
  hostname "ephemeral.jail"
  ip4 :disable
  ip6 :disable
  securelevel 3
end

status = FreeBSD::Jail.with(spec) do |jail|
  puts "running #{command.inspect} in #{jail.name} (jid #{jail.jid})"
  jail.run(command[0], command[1..], output: STDOUT, error: STDERR)
end

puts "exit #{status.exit_code}; jail gone: #{FreeBSD::Jail.find(spec.name || "").nil?}"
