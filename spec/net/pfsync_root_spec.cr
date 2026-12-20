require "./spec_helper"

private alias PS = FreeBSD::Net::PfSync

# Root-only (CI): the one pfsync interface (loading pf and pfsync) with a
# tap as sync device and a unicast peer, so nothing is sent anywhere.
describe "FreeBSD::Net::PfSync (root)" do
  it "creates, configures and destroys pfsync0" do
    pending!("requires root") unless NET_ROOT
    with_cleanup do |created|
      tap = FreeBSD::Net.create(:tap)
      created << tap
      pfsync = FreeBSD::Net.create(:pfsync) do
        syncdev tap
        syncpeer "192.0.2.1"
        maxupd 64
        defer true
        up
      end
      # pfsync0 exists once the module is loaded and cannot be destroyed:
      # put it back to its defaults at the end instead.
      pfsync.name.should eq("pfsync0")
      pfsync.kind.should eq("pfsync")
      pfsync.pfsync?.should be_true
      tap.pfsync?.should be_false

      config = pfsync.pfsync
      config.syncdev.should eq(tap.name)
      config.syncpeer.try(&.ip).should eq("192.0.2.1")
      config.multicast?.should be_false
      config.maxupdates.should eq(64)
      config.defer?.should be_true
      config.version.should eq(1500)

      shown = netcmd("ifconfig", pfsync.name)
      shown.should contain("syncdev: #{tap.name}")
      shown.should contain("syncpeer: 192.0.2.1")
      shown.should contain("maxupd: 64")
      shown.should contain("defer: on")

      # Changes keep the rest.
      pfsync.configure_pfsync do
        maxupd 32
        defer false
        pfsync_version 1400
      end
      config = pfsync.pfsync
      config.syncdev.should eq(tap.name)
      config.syncpeer.try(&.ip).should eq("192.0.2.1")
      config.maxupdates.should eq(32)
      config.defer?.should be_false
      config.version.should eq(1400)
      netcmd("ifconfig", pfsync.name).should contain("defer: off")

      # Back to multicast, without a sync device.
      pfsync.update do
        syncdev nil
        syncpeer nil
      end
      config = pfsync.pfsync
      config.syncdev.should be_nil
      config.multicast?.should be_true

      PS.stats.received.size.should eq(17)

      expect_raises(FreeBSD::Net::Error) { pfsync.configure_pfsync { syncdev "nonexistent0" } }
      pfsync.update do
        maxupd 128
        defer false
        pfsync_version 1500
        down
      end
    end
  end
end
