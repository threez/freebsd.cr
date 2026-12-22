require "./spec_helper"
require "file_utils"

# Module layering policy: requiring a module must not load heavier domain
# modules it only integrates with optionally (see README "Module layering").
# Each entry lists modules a bare `require "freebsd/<entry>"` must NOT pull in.
private POLICY = {
  "kqueue"        => %w[jail rctl mount devfs cpuset net mac pf dummynet procstat],
  "rc"            => %w[jail rctl mount devfs cpuset net mac pf dummynet procstat],
  "procstat"      => %w[rctl jail],
  "host"          => %w[procstat rctl jail],
  "devd"          => %w[rctl jail],
  "sandbox"       => %w[jail zfs pf pkg bhyve netgraph rctl procstat host],
  "privsep"       => %w[jail zfs pf pkg bhyve netgraph rctl procstat host],
  "casper"        => %w[jail zfs pf pkg bhyve netgraph rctl procstat host],
  "capsicum"      => %w[jail zfs pf pkg bhyve netgraph rctl procstat host],
  "jail"          => ["rctl", "mount", "devfs", "cpuset", "net", "mac", "pf", "dummynet", "procstat", "kqueue", "rc"],
  "jail/mount"    => ["rctl", "devfs", "cpuset", "net", "mac", "pf", "dummynet", "procstat", "kqueue", "rc"],
  "jail/cpuset"   => ["rctl", "mount", "devfs", "net", "mac", "pf", "dummynet", "procstat"],
  "jail/net"      => ["rctl", "mount", "devfs", "cpuset", "mac", "pf", "dummynet", "procstat"],
  "bhyve"         => ["rctl", "cpuset", "net", "jail"],
  "bhyve/rctl"    => ["cpuset", "net", "jail"],
  "netgraph"      => ["net", "netlink", "jail"],
  "zfs"           => ["procstat", "rctl", "jail", "net"],
  "services/pkg"  => %w[jail rc],
  "services/host" => %w[jail rc],
}

private def freebsd_modules(entry : String) : Set(String)
  root = File.expand_path("..", __DIR__)
  dir = File.tempname("require_policy")
  Dir.mkdir_p(dir)
  begin
    file = File.join(dir, "t.cr")
    File.write(file, %(require "#{Path["#{root}/src/freebsd/#{entry}"].relative_to(dir)}"\n))
    output = IO::Memory.new
    Process.run("crystal", ["tool", "dependencies", "-f", "flat", file], output: output, error: Process::Redirect::Close)
    set = Set(String).new
    output.to_s.scan(%r{src/freebsd/([a-z_]+)}) { |m| set << m[1] }
    set
  ensure
    FileUtils.rm_rf(dir)
  end
end

describe "module layering" do
  POLICY.each do |entry, forbidden|
    it "require freebsd/#{entry} does not load #{forbidden.join(", ")}" do
      loaded = freebsd_modules(entry)
      loaded.should_not be_empty
      (loaded & forbidden.to_set).should be_empty
    end
  end

  it "freebsd/jail/all brings every feature and bridge" do
    loaded = freebsd_modules("jail/all")
    ["rctl", "mount", "devfs", "cpuset", "net", "mac", "pf", "dummynet", "procstat", "kqueue", "rc"].each do |name|
      loaded.should contain(name)
    end
  end
end
