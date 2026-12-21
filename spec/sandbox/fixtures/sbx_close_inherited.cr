# Fixture for spec/sandbox/sbx_hardening_spec.cr: the `close_inherited`
# directive closes descriptors the shell handed over (3, 5) except `keep` (4).

require "../../../src/freebsd/sandbox"

FreeBSD::Sandbox.define do
  open("data", File) { File.open(ENV["SBX_FILE"], "r") }
  close_inherited keep: [4]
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
