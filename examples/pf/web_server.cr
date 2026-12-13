# Loads the rules of a small web server into an anchor: block a table of
# abusers, allow http/https, rate limit ssh and put brute-forcers into the
# table, redirect port 8080 to a backend. Prints the rules as pfctl would.
# Must run as root; the main rule set must call `anchor "web"` and
# `rdr-anchor "web"`.
#
#   crystal run examples/pf/web_server.cr -- em0
require "../../src/freebsd/pf"

interface = ARGV[0]? || abort "usage: web_server <interface>"

definition = FreeBSD::PF.load(anchor: "web") do
  table "abusers", persist: true
  rdr on: interface, proto: :tcp, to: "(#{interface})", port: 8080, rdr_to: "127.0.0.1", rdr_port: 3000
  block :in, quick: true, on: interface, from: "<abusers>", label: "abusers"
  pass :in, on: interface, proto: :tcp, to: "(#{interface})", port: [80, 443], label: "web"
  pass :in, on: interface, proto: :tcp, to: "(#{interface})", port: 22, label: "ssh" do
    max_src_conn 20
    max_src_conn_rate "10/30"
    overload "<abusers>", flush: :global
  end
  pass :out, on: interface
end
puts definition
