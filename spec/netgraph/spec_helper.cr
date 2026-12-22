require "../spec_helper"
require "file_utils"
require "../../src/freebsd/netgraph/all"

# Root (CI) runs build throw-away graphs (never touching the VM's NIC);
# other runs check parsing and struct layouts.
NETGRAPH_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

NG_CMD_PATHS = {"ngctl" => "/usr/sbin/ngctl", "ifconfig" => "/sbin/ifconfig", "ping" => "/sbin/ping",
                "pfctl" => "/sbin/pfctl", "kldload" => "/sbin/kldload"}

def ngcmd(*args : String) : String
  output = IO::Memory.new
  error = IO::Memory.new
  status = Process.run(NG_CMD_PATHS.fetch(args[0], args[0]), args[1..].to_a, output: output, error: error)
  raise "#{args.join(' ')} failed: #{error}#{output}" unless status.success?
  output.to_s
end

# True when one ping to `address` is answered within 3 seconds.
def ping?(address : String) : Bool
  Process.run("/sbin/ping", ["-c", "1", "-t", "3", address], output: Process::Redirect::Close,
    error: Process::Redirect::Close).success?
end

# A node name unique to this run.
def ng_name(tag : String) : String
  "cr#{tag}#{Process.pid % 100000}"
end
