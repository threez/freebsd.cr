# Prints devd events as they arrive, like `cat /var/run/devd.pipe`, with
# rctl devctl matches decoded. An optional argument filters by system.
#
#   crystal run examples/devd/monitor.cr            # everything
#   crystal run examples/devd/monitor.cr -- IFNET   # interfaces only
require "../../src/freebsd/devd"

system = ARGV[0]?
devd = FreeBSD::Devd.open
puts "listening on #{devd.path} (Ctrl-C to stop)"
devd.each(system: system) do |event|
  if violation = event.rctl
    puts "rctl: pid #{violation.pid} (uid #{violation.ruid}, jail #{violation.jail}) exceeded #{violation.rule}"
  elsif event.notify?
    details = event.data.map { |key, value| "#{key}=#{value}" }.join(' ')
    puts "#{event.system} #{event.subsystem} #{event.type} #{details}".rstrip
  else
    puts "#{event.type.downcase} #{event.device || "(no driver)"} on #{event.parent}"
  end
end
