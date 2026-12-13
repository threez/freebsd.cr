require "../spec_helper"
require "file_utils"
require "../../src/freebsd/net"

# Root (CI) runs create and change cloned interfaces only (never the VM's
# own NIC); other runs read interfaces and check parsing and layouts.
NET_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

NET_CMD_PATHS = {"ifconfig" => "/sbin/ifconfig", "jexec" => "/usr/sbin/jexec"}

# Runs a command and returns its stdout; raises on failure.
def netcmd(*args : String) : String
  output = IO::Memory.new
  error = IO::Memory.new
  status = Process.run(NET_CMD_PATHS.fetch(args[0], args[0]), args[1..].to_a, output: output, error: error)
  raise "#{args.join(' ')} failed: #{error}" unless status.success?
  output.to_s
end

# Destroys the interfaces the block creates, whatever happens.
def with_cleanup(&)
  created = [] of FreeBSD::Net::Interface
  begin
    yield created
  ensure
    created.reverse_each { |iface| iface.destroy rescue nil }
  end
end
