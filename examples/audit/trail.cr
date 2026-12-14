# Prints audit records like `praudit -l`: from a trail file, or live from
# auditpipe(4) with a class selection (root, auditd running).
#
#   crystal run examples/audit/trail.cr -- /var/audit/current
#   crystal run examples/audit/trail.cr -- --live ex,lo
require "../../src/freebsd/audit"

if ARGV[0]? == "--live"
  classes = ARGV[1]? || "ex,lo"
  FreeBSD::Audit::Pipe.open(classes: classes) do |pipe|
    STDERR.puts "reading #{classes} records from #{FreeBSD::Audit::Pipe::DEVICE} (Ctrl-C to stop)"
    pipe.each { |record| puts record.to_line }
  end
else
  path = ARGV[0]? || FreeBSD::Audit::Trail.current || abort "no trail given and auditd is not writing one"
  failures = 0
  FreeBSD::Audit::Trail.each_record(path) do |record|
    puts record.to_line
    failures += 1 unless record.success?
  end
  STDERR.puts "#{failures} failed events"
end
