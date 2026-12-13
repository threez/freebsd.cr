# Shows every WireGuard interface like `wg show` and prints a fresh key
# pair (reading works without root; keys need no privileges at all).
#
#   crystal run examples/net/wireguard.cr
require "../../src/freebsd/net"

alias WG = FreeBSD::Net::WireGuard

key = WG::Key.generate
puts "new private key: #{key}"
puts "its public key:  #{key.public_key}"

FreeBSD::Net.interfaces.select(&.wireguard?).each do |iface|
  config = iface.wireguard
  puts "\ninterface: #{iface.name}"
  config.public_key.try { |public_key| puts "  public key: #{public_key}" }
  config.listen_port.try { |port| puts "  listening port: #{port}" }
  config.peers.each do |peer|
    puts "\npeer: #{peer.public_key}"
    peer.endpoint.try { |endpoint| puts "  endpoint: #{endpoint}" }
    puts "  allowed ips: #{peer.allowed_ips.join(", ")}" unless peer.allowed_ips.empty?
    peer.last_handshake.try { |time| puts "  latest handshake: #{(Time.utc - time).total_seconds.to_i} seconds ago" }
    puts "  transfer: #{peer.rx_bytes} B received, #{peer.tx_bytes} B sent"
  end
end
