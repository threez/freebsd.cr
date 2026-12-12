# Creates a throw-away jail sharing the host's filesystem, runs commands
# and a Crystal block inside it, then removes it. Must run as root.
#
#   crystal run -D without_mt examples/jail/create_and_run.cr
require "../../src/freebsd/jail"

jail = FreeBSD::Jail.create(
  name: "example_#{Process.pid}",
  path: "/",
  "host.hostname": "example.jail",
)

begin
  puts "created #{jail.name} (jid #{jail.jid})"

  buffer = IO::Memory.new
  jail.run("hostname", output: buffer)
  puts "hostname inside: #{buffer.to_s.chomp}"

  # Stream output through a pipe.
  process = jail.spawn("/bin/sh", ["-c", "for i in 1 2 3; do echo tick $i; done"], output: :pipe)
  process.output.try &.each_line { |line| puts "  #{line}" }
  puts "sh exited with #{process.wait.exit_code}"

  # Fork a Crystal block into the jail.
  pd = jail.fork do
    puts "  hello from #{System.hostname}, jailed pid #{Process.pid}"
    0
  end
  pd.wait
  pd.close
ensure
  jail.remove
  puts "removed"
end
