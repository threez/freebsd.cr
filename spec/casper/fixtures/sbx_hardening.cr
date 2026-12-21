# Fixture for spec/casper/sbx_hardening_spec.cr.
#
# Three registered helpers (two raw ones and the audit helper with an event
# allow-list). Prints one line per check; the spec asserts on the lines.

require "../../../src/freebsd/casper"
require "../../../src/freebsd/casper/audit_helper"

# Number of descriptors >= 3 that are sockets in this process.
def sbx_count_sockets : Int32
  n = 0
  (3..127).each do |fd|
    st = uninitialized LibC::Stat
    next unless LibC.fstat(fd, pointerof(st)) == 0
    n += 1 if (st.st_mode & LibC::S_IFMT) == LibC::S_IFSOCK
  end
  n
end

FreeBSD::Casper::Helper.register(name: "sbxone") do |server|
  server.serve { |_op, _payload| sbx_count_sockets.to_s.to_slice }
end

FreeBSD::Casper::Helper.register(name: "sbxtwo") do |server|
  server.serve { |_op, _payload| sbx_count_sockets.to_s.to_slice }
end

FreeBSD::Casper.register_audit_helper(events: [FreeBSD::Audit::AUE.new(40000_u16)])

one = FreeBSD::Casper::Helper.client("sbxone")
two = FreeBSD::Casper::Helper.client("sbxtwo")
puts "sockets-one=#{String.new(one.request("count"))}"
puts "sockets-two=#{String.new(two.request("count"))}"

def sbx_try_event(number : UInt16) : String
  FreeBSD::Casper::AuditHelper::Event.discard(FreeBSD::Audit::AUE.new(number)) do |r|
    r.subject
    r.text "sbx hardening fixture"
    r.return_success
  end
  "accepted"
rescue ex
  "refused: #{ex.message}"
end

puts "event-kernel=#{sbx_try_event(6152_u16)}"
puts "event-unlisted=#{sbx_try_event(32768_u16)}"
puts "event-listed=#{sbx_try_event(40000_u16)}"

# A request above the helper's payload cap: the helper refuses to allocate and
# exits, the client sees the connection fail.
begin
  one.request("big", Bytes.new(2 * 1024 * 1024))
  puts "oversize=accepted"
rescue IO::Error
  puts "oversize=refused"
end
puts "done"
