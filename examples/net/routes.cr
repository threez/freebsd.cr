# Prints the routing tables of every FIB, like `netstat -rn` (works
# without root).
#
#   crystal run examples/net/routes.cr
require "../../src/freebsd/net"

FreeBSD::Net.fibs.times do |fib|
  puts "FIB #{fib}:"
  FreeBSD::Net.routes(fib: fib).each do |route|
    printf "  %-40s %s\n", route, route.flags
  end
end

if route = FreeBSD::Net.default_route
  puts "default gateway: #{route.gateway || "(direct)"} on #{route.interface}"
end
