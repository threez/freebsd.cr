# Shows which MAC policies are loaded and their rules, like `ugidfw list`
# and `sysctl security.mac.portacl.rules security.mac.do.rules` (works
# without root), and how a rule reads in the DSL.
#
#   crystal run examples/mac/policies.cr
require "../../src/freebsd/mac"

alias MAC = FreeBSD::MAC

MAC::MODULES.each do |policy, name|
  puts "#{name}: #{MAC.loaded?(policy) ? "loaded" : "not loaded"}"
end

if MAC.loaded?(:bsdextended)
  puts "\nugidfw rules:"
  MAC::BSDExtended.rules.each { |entry| puts "  #{entry}" }
end
puts "\nportacl rules: #{MAC::PortACL.rules.join(", ")}" if MAC.loaded?(:portacl)
puts "\nmac_do rules: #{MAC::Do.rules.join("; ")}" if MAC.loaded?(:do)

rule = MAC::BSDExtended::Rule.build do
  subject uid: 1001..1999
  object uid: 0, type: [:regular, :directory]
  mode :read, :stat, :exec
end
puts "\nexample ugidfw rule: #{rule}"
puts "example mac_do rule: #{MAC::Do.build { allow gid: 0, to: "uid=0" }.first}"
