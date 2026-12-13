require "./spec_helper"
require "../../src/freebsd/netgraph"

# Root-only (CI): a bhyve guest whose network interface attaches to a
# netgraph bridge hook (`network :netgraph, path:, peerhook:`).
describe "FreeBSD::Bhyve with netgraph (root)" do
  it "attaches a guest NIC to a netgraph bridge" do
    pending!("requires root") unless BHYVE_ROOT
    pending!("no UEFI firmware") unless File.exists?(FreeBSD::Bhyve::UEFI_FIRMWARE)
    bridge = FreeBSD::Netgraph::Bridge.create("crbv#{Process.pid % 100000}") { eiface }
    begin
      link = bridge.free_link
      spec = FreeBSD::Bhyve.spec(test_vm("ng")) do
        memory "256M"
        uefi
        console :stdio
        network :netgraph, path: bridge.path, peerhook: link
      end
      spec.to_config.values.should contain(link)
      FreeBSD::Bhyve.with(spec, output: Process::Redirect::Close) do |guest|
        guest.running?.should be_true
        hook = bridge.links.find { |candidate| candidate.name == link } || fail "#{link} not connected: #{guest.error_output}"
        hook.peer.type.should eq("socket") # bhyve's own ng_socket node
        shown = IO::Memory.new
        Process.run("/usr/sbin/ngctl", ["show", bridge.path], output: shown).success?.should be_true
        shown.to_s.should match(/#{link}\s+\S+\s+socket/)
      end
      bridge.links.map(&.name).should_not contain(link) # bhyve's socket went with it
    ensure
      bridge.destroy
    end
  end
end
