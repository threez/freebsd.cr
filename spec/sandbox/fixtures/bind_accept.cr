# Fixture for spec/sandbox/bind_accept_spec.cr: a `bind` listener with the
# default rights serves one connection in capability mode (accepted sockets
# inherit the listener's rights, so reading and writing must work).
require "../../../src/freebsd/sandbox"

FreeBSD::Sandbox.define do
  bind "listener", "127.0.0.1", 0
end

server = FreeBSD::Sandbox.listener
puts server.local_address.port
STDOUT.flush
client = server.accept
client.puts "echo:#{client.gets}"
client.close
