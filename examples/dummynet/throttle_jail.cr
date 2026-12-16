# Throttles a VNET jail: dummynet pipes limit its download and upload
# bandwidth, pf sends the jail's traffic through them on the host side of
# its epair, and rctl caps its CPU and disk writes (when racct is enabled).
# A TCP transfer each way between host and jail shows the effect.
#
# Must run as root. If the main pf rule set is empty, the example installs
# `anchor "throttle/*"` for the duration of the run (and enables pf);
# otherwise your main rule set must already call that anchor.
#
#   crystal run -D without_mt examples/dummynet/throttle_jail.cr -- 20 5
#   (download and upload in Mbit/s; defaults 20 and 5)
require "socket"
require "../../src/freebsd/dummynet"
require "../../src/freebsd/jail"
require "../../src/freebsd/kld"
require "../../src/freebsd/net"
require "../../src/freebsd/pf"
require "../../src/freebsd/rctl"

download_mbit = (ARGV[0]? || "20").to_i
upload_mbit = (ARGV[1]? || "5").to_i
host_ip = "192.0.2.1"
jail_ip = "192.0.2.2"
port = 5201

FreeBSD::Kld.ensure_loaded("dummynet")
FreeBSD::Kld.ensure_loaded("pf")

# Connects to the jail, retrying until its nc is listening.
def connect(address : String, port : Int32) : TCPSocket
  20.times do
    return TCPSocket.new(address, port, connect_timeout: 1.second)
  rescue Socket::ConnectError
    sleep 100.milliseconds
  end
  raise "nothing listens on #{address}:#{port} in the jail"
end

# A pipe's counters. Dummynet drops a flow's counters soon after it goes
# idle, so read them right after the transfer.
def report(number : Int32) : Nil
  flows = FreeBSD::Dummynet.pipe(number).flows
  puts "pipe #{number}: #{flows.sum(&.packets)} packets, #{flows.sum(&.drops)} drops"
end

def mbit(bytes : Int, time : Time::Span) : String
  "%.1f Mbit/s" % (bytes * 8 / time.total_seconds / 1_000_000)
end

host_side, jail_side = FreeBSD::Net.epair
host_side.update do
  address "#{host_ip}/24"
  up
end

spec = FreeBSD::Jail.spec("throttle_#{Process.pid}") do
  path "/"
  hostname "throttled.jail"
  vnet_interface jail_side do
    address "#{jail_ip}/24"
    up
  end
  if FreeBSD::Rctl.enabled?
    limits do
      pcpu 50                           # half a core: for pcpu, deny slows the jail down (throttle is for I/O rates only)
      writebps "10m", action: :throttle # 10 MB/s of filesystem writes
    end
  end
end

main_ruleset_installed = false
pf_was_running = FreeBSD::PF.running?
anchor_path = "throttle/#{spec.name}"
down_pipe = up_pipe = 0

begin
  FreeBSD::Jail.with(spec) do |jail|
    # One pipe per direction, numbered after the jail.
    down_pipe = 2 * (jail.jid % 30_000) + 1
    up_pipe = down_pipe + 1
    FreeBSD::Dummynet.configure_pipe(down_pipe, bandwidth: download_mbit * 1_000_000)
    FreeBSD::Dummynet.configure_pipe(up_pipe, bandwidth: upload_mbit * 1_000_000)

    if FreeBSD::PF.rules("").empty?
      FreeBSD::PF.load { anchor "throttle/*" }
      main_ruleset_installed = true
    else
      puts "note: the main pf rule set must call anchor \"throttle/*\""
    end
    FreeBSD::PF.enable

    # A state's first packet decides the direction: traffic in that
    # direction goes through the first pipe, its replies through the second.
    # Packets from the jail arrive *in* on the host side of the epair.
    definition = FreeBSD::PF.load(anchor: anchor_path) do
      pass :in, on: host_side.name, dnpipe: {up_pipe, down_pipe}  # the jail connects out
      pass :out, on: host_side.name, dnpipe: {down_pipe, up_pipe} # something connects to the jail
    end
    puts "jail #{jail.name} (jid #{jail.jid}), #{host_side.name} <-> #{jail_side.name}"
    puts definition
    puts jail.rctl.rules.join("\n") if FreeBSD::Rctl.enabled?
    puts

    # Download: the host connects to an nc in the jail (the `pass out`
    # rule) and sends it data, which goes through the download pipe.
    size = download_mbit * 250_000 # ~2 s at the configured rate
    receiver = jail.spawn("/bin/sh", ["-c", "nc -l -d #{port} > /dev/null"])
    socket = connect(jail_ip, port)
    chunk = Bytes.new(64 * 1024)
    took = Time.measure do
      sent = 0
      while sent < size
        n = Math.min(chunk.size, size - sent)
        socket.write(chunk[0, n])
        sent += n
      end
      socket.close_write
      socket.gets_to_end # nc closes once it has read everything
    end
    socket.close
    receiver.wait
    puts "download #{size / 1_000_000} MB: #{took.total_seconds.round(2)} s, #{mbit(size, took)} (pipe #{down_pipe}: #{download_mbit} Mbit/s)"
    report(down_pipe)
    # DEBUG (temporary): repeat the download with variations.
    puts "debug: kern.hz=#{`sysctl -n kern.hz`.strip} jail pcpu=#{FreeBSD::Rctl.enabled? ? jail.rctl.usage[FreeBSD::Rctl::Resource::Pcpu]? : "-"}"
    debug_download = ->(label : String, cmd : String) do
      r = jail.spawn("/bin/sh", ["-c", cmd])
      s = connect(jail_ip, port)
      t = Time.measure do
        sent = 0
        while sent < size
          n = Math.min(chunk.size, size - sent)
          s.write(chunk[0, n])
          sent += n
        end
        s.close_write
        s.gets_to_end
      end
      s.close
      r.wait
      puts "debug #{label}: #{mbit(size, t)}"
    end
    debug_download.call("again", "nc -l -d #{port} > /dev/null")
    if FreeBSD::Rctl.enabled?
      jail.rctl.unlimit
      debug_download.call("no rctl", "nc -l -d #{port} > /dev/null")
    end
    debug_download.call("no pf/pipe", "nc -l -d #{port} > /dev/null") if FreeBSD::PF.flush(anchor_path).nil?
    FreeBSD::PF.load(anchor: anchor_path) do
      pass :in, on: host_side.name, dnpipe: {up_pipe, down_pipe}
      pass :out, on: host_side.name, dnpipe: {down_pipe, up_pipe}
    end
    FreeBSD::Dummynet.configure_pipe(down_pipe, bandwidth: download_mbit * 1_000_000, queue_size: 100)
    debug_download.call("queue 100", "nc -l -d #{port} > /dev/null")
    FreeBSD::Dummynet.configure_pipe(down_pipe, bandwidth: download_mbit * 1_000_000)

    # Upload: an nc in the jail connects to the host (the `pass in` rule)
    # and sends zeros, which go through the upload pipe.
    size = upload_mbit * 250_000
    server = TCPServer.new(host_ip, port)
    sender = jail.spawn("/bin/sh", ["-c", "dd if=/dev/zero bs=#{size} count=1 2>/dev/null | nc -N #{host_ip} #{port}"])
    socket = server.accept
    received = 0
    took = Time.measure do
      while (n = socket.read(chunk)) > 0
        received += n
      end
    end
    socket.close
    server.close
    sender.wait
    puts "upload   #{received / 1_000_000} MB: #{took.total_seconds.round(2)} s, #{mbit(received, took)} (pipe #{up_pipe}: #{upload_mbit} Mbit/s)"
    report(up_pipe)
  end
ensure
  FreeBSD::PF.flush(anchor_path) rescue nil
  FreeBSD::PF.flush("") if main_ruleset_installed
  FreeBSD::PF.disable unless pf_was_running
  {down_pipe, up_pipe}.each { |number| FreeBSD::Dummynet.delete_pipe(number) rescue nil if number > 0 }
  host_side.destroy rescue nil
end
