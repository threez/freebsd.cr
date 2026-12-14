# Lists the kernel linker's files and modules, like kldstat -v, and
# loads and unloads a module when run as root.
#
#   crystal run examples/kld/kld.cr [module]
require "../../src/freebsd/kld"

FreeBSD::Kld.files.each do |file|
  puts file
  file.modules.first(5).each { |mod| puts "      #{mod.id.to_s.rjust(4)} #{mod.name}" }
  more = file.modules.size - 5
  puts "      … #{more} more" if more > 0
end

name = ARGV[0]? || "if_disc"
puts
puts "#{name}: #{FreeBSD::Kld.loaded?(name) ? "loaded" : "not loaded"}"
if LibC.getuid == 0 && !FreeBSD::Kld.loaded?(name)
  file = FreeBSD::Kld.load(name)
  puts "loaded #{file.path} as file #{file.id}, modules: #{file.modules.map(&.name).join(", ")}"
  file.unload
  puts "unloaded again"
end
