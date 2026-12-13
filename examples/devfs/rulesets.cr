# Prints every devfs ruleset and its rules, like `devfs rule showsets` plus
# `devfs rule -s N show`. Needs root.
#
#   crystal run examples/devfs/rulesets.cr
require "../../src/freebsd/devfs"

names = FreeBSD::Devfs.read_conf.to_h { |definition| {definition.number, definition.name} } rescue {} of Int32 => String

FreeBSD::Devfs.rulesets.each do |set|
  puts "ruleset #{set.number}#{names[set.number.to_i]?.try { |name| " (#{name})" }}"
  set.rules.each { |rule| puts "  #{rule}" }
end
