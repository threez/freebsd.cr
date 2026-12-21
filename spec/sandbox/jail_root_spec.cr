require "../spec_helper"
require "../../src/freebsd/jail/all"

# Root-only (CI): the `jail` directive of Sandbox.define, end to end.
describe "FreeBSD::Sandbox jail directive (root)" do
  it_on_capsicum "jails main and a privsep child, each in its own ephemeral jail" do
    pending!("requires root") unless LibC.getuid == 0

    base = "sbx_#{Process.pid}_#{Random.rand(1_000_000)}"
    bin = File.tempname("sandbox_jail_root", "")
    build = Process.run(CRYSTAL_BIN, ["build", File.join(__DIR__, "fixtures", "jail_root.cr"), "-o", bin] + CRYSTAL_BUILD_FLAGS,
      output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
    raise "fixture build failed" unless build.success?
    begin
      process = Process.new(bin, input: Process::Redirect::Pipe, output: Process::Redirect::Pipe,
        error: Process::Redirect::Inherit, env: {"FIXTURE_JAIL" => base})
      lines = [] of String
      while line = process.output.gets
        lines << line
        break if line == "ready"
      end
      output = lines.join('\n')
      nobody = `id -u nobody`.strip

      output.should contain("main host=main.jail uid=0")
      output.should contain("worker host=worker.jail uid=#{nobody}")

      main_jail = FreeBSD::Jail.find("#{base}_main") || fail "main jail missing:\n#{output}"
      worker_jail = FreeBSD::Jail.find("#{base}_worker") || fail "worker jail missing:\n#{output}"
      main_jail.hostname.should eq("main.jail")
      worker_jail["ip4"].should eq("disable")

      process.input.close
      process.output.gets_to_end.should contain("done")
      process.wait.success?.should be_true

      # Owning descriptors: the jails go away with their processes.
      FreeBSD::Jail.find("#{base}_main").should be_nil
      FreeBSD::Jail.find("#{base}_worker").should be_nil
    ensure
      File.delete(bin) if File.exists?(bin)
      {"#{base}_main", "#{base}_worker"}.each do |name|
        FreeBSD::Jail.find(name).try(&.remove) rescue nil
      end
    end
  end
end
