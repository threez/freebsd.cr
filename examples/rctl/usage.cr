# Shows what a subject uses and which rules apply, like `rctl -u` / `rctl -l`.
# Needs root and kern.racct.enable=1.
#
#   crystal run examples/rctl/usage.cr                # this process
#   crystal run examples/rctl/usage.cr -- jail:web    # any subject
require "../../src/freebsd/rctl"

unless FreeBSD::Rctl.enabled?
  abort "resource accounting is off: set kern.racct.enable=1 in /boot/loader.conf and reboot"
end

subject = ARGV.first?.try { |text| FreeBSD::Rctl::Subject.parse(text) } || FreeBSD::Rctl.process

puts "#{subject}:"
subject.usage.each do |resource, amount|
  value = resource.bytes? ? "#{amount.humanize_bytes}#{resource.rate? ? "/s" : ""}" : amount.to_s
  puts "  #{resource.kernel_name.ljust(16)} #{value}"
end

rules = subject.kind.process? ? subject.limits : subject.rules
puts rules.empty? ? "no rules" : "rules:"
rules.each { |rule| puts "  #{rule}" }
