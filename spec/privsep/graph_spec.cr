require "../spec_helper"

# End-to-end test of a privsep process graph declared in Sandbox.define. A
# graph forks before the Crystal runtime starts and ends in cap_enter, so it
# runs as a built fixture subprocess (spec/privsep/fixtures/graph.cr).
private GRAPH_BIN = File.tempname("privsep_graph", "")
private GRAPH_KEY = File.tempname("privsep_key", "")

private def build_graph_fixture : Nil
  return if File.exists?(GRAPH_BIN)
  fixture = File.join(__DIR__, "fixtures", "graph.cr")
  build = Process.run(CRYSTAL_BIN, ["build", fixture, "-o", GRAPH_BIN] + CRYSTAL_BUILD_FLAGS,
    output: Process::Redirect::Inherit, error: Process::Redirect::Inherit)
  raise "fixture build failed" unless build.success?
  File.write(GRAPH_KEY, "\x01\x02\x03\x04")
end

private def run_graph(mode : String) : {Process::Status, String, String}
  build_graph_fixture
  stdout = IO::Memory.new
  stderr = IO::Memory.new
  status = Process.run(GRAPH_BIN, [mode], output: stdout, error: stderr,
    env: {"FIXTURE_KEY" => GRAPH_KEY})
  {status, stdout.to_s, stderr.to_s}
end

# No process titled `<bin>.engine` / `<bin>.kms` may survive the group.
private def leftover_children : Array(String)
  output = IO::Memory.new
  Process.run("pgrep", ["-lf", File.basename(GRAPH_BIN)], output: output)
  output.to_s.lines.reject(&.blank?)
end

describe "privsep process graph" do
  it_on_capsicum "serves calls across main -> engine -> kms" do
    status, output, err = run_graph("ok")
    status.exit_code.should eq(0), err
    output.should contain("render=world:766d716865") # "world" XOR repeating key 01 02 03 04
    output.should contain("process=kms capmode=true traced_off=true root_uid=0")
    output.should contain("main-no-edge-to-kms")
    output.should contain("main-cannot-read-key")
    output.should contain("done")
    sleep 200.milliseconds
    leftover_children.should be_empty
  end

  it_on_capsicum "fails fast when a child dies" do
    status, output, err = run_graph("crash")
    status.exit_code.should eq(69)
    output.should_not contain("not-reached")
    err.should contain("peer engine gone")
    sleep 200.milliseconds
    leftover_children.should be_empty
  end

  it_on_capsicum "fails closed when a compromised child violates the protocol" do
    status, output, err = run_graph("evil")
    status.exit_code.should eq(70)
    output.should_not contain("not-reached")
    err.should contain("kms reports trap (violation) peer=engine")
    sleep 200.milliseconds
    leftover_children.should be_empty
  end
end

Spec.after_suite do
  File.delete(GRAPH_BIN) if File.exists?(GRAPH_BIN)
  File.delete(GRAPH_KEY) if File.exists?(GRAPH_KEY)
end
