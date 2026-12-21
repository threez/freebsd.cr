# Fixture for spec/sandbox/sbx_hardening_spec.cr: the `open` directive limits a
# file handle to what its open mode needs unless `rights: false` is given.

require "../../../src/freebsd/sandbox"

FreeBSD::Sandbox.define do
  open("ro", File) { File.open(ENV["SBX_FILE"], "r") }
  open("rw", File) { File.open(ENV["SBX_FILE"], "r+") }
  open("raw", File, rights: false) { File.open(ENV["SBX_FILE"], "r") }
end

def sbx_report(label : String, fd : Int32) : Nil
  rights = FreeBSD::Capsicum::Capability::Rights.of(fd)
  puts "#{label}-read=#{rights.includes?(:read)}"
  puts "#{label}-write=#{rights.includes?(:write)}"
  puts "#{label}-fchmod=#{rights.includes?(:fchmod)}"
  puts "#{label}-fchown=#{rights.includes?(:fchown)}"
  puts "#{label}-ftruncate=#{rights.includes?(:ftruncate)}"
end

sbx_report("ro", FreeBSD::Sandbox.ro.fd)
sbx_report("rw", FreeBSD::Sandbox.rw.fd)
sbx_report("raw", FreeBSD::Sandbox.raw.fd)
puts "ro-content=#{FreeBSD::Sandbox.ro.gets_to_end.strip}"
puts "done"
