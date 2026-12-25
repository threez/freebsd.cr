# Two vnet jails with the host as the router between them, for specs that send
# real packets through pf:
#
#   guest jail 10.66.0.2 -- (bridge side) host (uplink side) -- 192.0.2.10 outside jail
#
# Rules on these epairs do not affect the VM's own network.
module PfTraffic
  private PATHS = {"jail" => "/usr/sbin/jail", "jexec" => "/usr/sbin/jexec", "ifconfig" => "/sbin/ifconfig",
                   "sysctl" => "/sbin/sysctl"}

  def self.run(*args : String) : String
    output = IO::Memory.new
    status = Process.run(PATHS[args[0]], args[1..].to_a, output: output, error: output)
    raise "#{args.join(' ')}: #{output}" unless status.success?
    output.to_s.strip
  end

  # What a listener in *server* sees when *client* connects to *address*:*port*:
  # the peer address, or nil when the connection does not get through.
  def self.peer(client : String, server : String, listen : String, address : String, port : Int32) : String?
    log = File.tempname("crpft")
    listener = Process.new("/usr/sbin/jexec", [server, "/usr/bin/nc", "-nvlw", "4", listen, port.to_s],
      output: Process::Redirect::Close, error: File.new(log, "w"))
    begin
      20.times do
        break if run("jexec", server, "/usr/bin/sockstat", "-4l").includes?("#{listen}:#{port}")
        sleep 0.1.seconds
      end
      Process.run("/usr/sbin/jexec", [client, "/usr/bin/nc", "-nz", "-w", "2", address, port.to_s])
      listener.terminate rescue nil
      listener.wait
      File.read(log).match(/from ([0-9.]+)/).try(&.[1])
    ensure
      File.delete?(log)
    end
  end

  def self.with_network(&)
    created = [] of String
    forwarding = run("sysctl", "-n", "net.inet.ip.forwarding")
    inner = "crpftin#{Process.pid}"
    outer = "crpftout#{Process.pid}"
    bridge_side = run("ifconfig", "epair", "create", "up")
    created << bridge_side
    uplink = run("ifconfig", "epair", "create", "up")
    created << uplink
    run("sysctl", "net.inet.ip.forwarding=1")
    run("ifconfig", bridge_side, "inet", "10.66.0.1/24")
    run("ifconfig", uplink, "inet", "192.0.2.1/24")
    {inner => {bridge_side, "10.66.0.2/24", "10.66.0.1"}, outer => {uplink, "192.0.2.10/28", "192.0.2.1"}}.each do |name, (host_side, address, gateway)|
      run("jail", "-c", "name=#{name}", "path=/", "persist", "vnet")
      created << name
      jail_side = "#{host_side.rchop}b"
      run("ifconfig", jail_side, "vnet", name)
      run("jexec", name, "/sbin/ifconfig", jail_side, "inet", address, "up")
      run("jexec", name, "/sbin/route", "add", "default", gateway)
    end
    yield uplink, bridge_side, inner, outer
  ensure
    created.try &.reverse_each do |name|
      name.starts_with?("epair") ? run("ifconfig", name, "destroy") : run("jail", "-r", name)
    rescue
    end
    run("sysctl", "net.inet.ip.forwarding=#{forwarding}") if forwarding
  end

  # What `transfer` saw.
  record Transfer, mbit : Float64, bytes : Int64, peer : String?

  # Sends *size* bytes over one TCP connection *client* opens to
  # *address*:*port*, where *server* listens on *listen*. The client sends
  # them, or with *reply* the server.
  def self.transfer(client : String, server : String, listen : String, address : String, port : Int32,
                    size : Int32, reply : Bool = false) : Transfer
    log = File.tempname("crpft")
    count = File.tempname("crpft")
    zeros = "dd if=/dev/zero bs=#{size} count=1 2>/dev/null"
    listener_command = "nc -nlvN -w 20 #{listen} #{port} 2>#{log}"
    client_command = "nc -nN -w 20 #{address} #{port}"
    listener_command, client_command = if reply
                                         {"#{zeros} | #{listener_command}", "#{client_command} </dev/null | wc -c >#{count}"}
                                       else
                                         {"#{listener_command} </dev/null | wc -c >#{count}", "#{zeros} | #{client_command}"}
                                       end
    listener_command = listener_command.sub("nc -nlvN", "nc -nlvdN") unless reply
    client_command = client_command.sub("nc -nN", "nc -nd") if reply
    listener = Process.new("/usr/sbin/jexec", [server, "/bin/sh", "-c", listener_command])
    begin
      50.times do
        break if run("jexec", server, "/usr/bin/sockstat", "-4l").includes?("#{listen}:#{port}")
        sleep 0.1.seconds
      end
      took = Time.measure do
        Process.run("/usr/sbin/jexec", [client, "/bin/sh", "-c", client_command])
        reply ? (listener.terminate rescue nil) : nil
        listener.wait
      end
      bytes = File.read(count).strip.to_i64? || 0_i64
      Transfer.new(bytes * 8 / took.total_seconds / 1_000_000, bytes, File.read(log).match(/from ([0-9.]+)/).try(&.[1]))
    ensure
      File.delete?(log)
      File.delete?(count)
    end
  end
end
