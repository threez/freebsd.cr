# Fixture for spec/sandbox/sbx_hardening_spec.cr: with `close_inherited false`
# the descriptors the shell handed over (3, 4, 5) stay open in the sandbox.

require "../../../src/freebsd/sandbox"

FreeBSD::Sandbox.define do
  close_inherited false
  open("data", File) { File.open(ENV["SBX_FILE"], "r") }
end

def sbx_fd_open?(fd : Int32) : Bool
  LibC.fcntl(fd, LibC::F_GETFD) >= 0
end

puts "sandboxed=#{FreeBSD::Capsicum.sandboxed?}"
puts "fd3=#{sbx_fd_open?(3)}"
puts "fd4=#{sbx_fd_open?(4)}"
puts "fd5=#{sbx_fd_open?(5)}"
puts "data=#{FreeBSD::Sandbox.data.gets_to_end.strip}"
puts "done"
