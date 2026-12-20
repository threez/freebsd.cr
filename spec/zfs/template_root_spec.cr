require "./spec_helper"

# Root-only (CI): golden-image templates, clones and snapshot lifecycle on
# volumes of the file-backed test pool.
describe "FreeBSD::ZFS templates (root)" do
  it "builds a template and clones it" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("tpl") do |fs|
      tpl = FreeBSD::ZFS::Template.create("#{fs.name}/golden", "8M") do |dev|
        dev.write("GOLDEN".to_slice)
      end
      tpl.exists?.should be_true
      volume = tpl.volume
      volume.get("volmode").should eq("dev")
      volume.get("refreservation").should eq("none")
      volume.size.should eq(8_u64 * 1024**2)

      vm = tpl.clone("#{fs.name}/vm1", size: "16M")
      vm.size.should eq(16_u64 * 1024**2)
      vm.origin.should eq("#{fs.name}/golden@golden")
      File.exists?(vm.device).should be_true
      File.open(vm.device, blocking: true) { |dev| dev.read_string(6).should eq("GOLDEN") }
      tpl.clones.should eq([vm.name])

      expect_raises(FreeBSD::ZFS::InvalidError) { tpl.clone("#{fs.name}/vm2", size: "4M") }
      FreeBSD::ZFS.exists?("#{fs.name}/vm2").should be_false
      expect_raises(FreeBSD::ZFS::BusyError) { tpl.destroy }
      vm.destroy # the clone pins golden@golden; the cleanup cannot remove that
    end
  end

  it "fills a template from an IO and removes a failed one" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("tplio") do |fs|
      tpl = FreeBSD::ZFS::Template.create("#{fs.name}/io", "4M", IO::Memory.new("DATA"), snapshot: "v1")
      tpl.snapshot_name.should eq("v1")
      FreeBSD::ZFS::Template.open("#{fs.name}/io", "v1").exists?.should be_true
      expect_raises(FreeBSD::ZFS::NotFoundError) { FreeBSD::ZFS::Template.open("#{fs.name}/io", "nope") }

      expect_raises(Exception, /boom/) do
        FreeBSD::ZFS::Template.create("#{fs.name}/bad", "4M") { |_| raise "boom" }
      end
      FreeBSD::ZFS.exists?("#{fs.name}/bad").should be_false
    end
  end

  it "grows but never shrinks" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("grow") do |fs|
      vol = FreeBSD::ZFS.create_volume("#{fs.name}/v", "4M", sparse: true)
      vol.grow_to("8M").size.should eq(8_u64 * 1024**2)
      vol.grow_to(8_u64 * 1024**2).size.should eq(8_u64 * 1024**2)
      expect_raises(FreeBSD::ZFS::InvalidError, /shrink/) { vol.grow_to("4M") }
      vol.size.should eq(8_u64 * 1024**2)
      vol.wait_device(5.seconds).should eq(vol.device)
    end
  end

  it "tracks dependents, rollback blockers and promotes them away" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("dep") do |fs|
      vol = FreeBSD::ZFS.create_volume("#{fs.name}/v", "4M", sparse: true)
      s1 = vol.snapshot("s1")
      s1.pending_delete?.should be_false
      vol.snapshot("s2")
      vol.snapshot("s3")
      vol.dependents.should be_empty

      c1 = s1.clone("#{fs.name}/c1")
      c2 = FreeBSD::ZFS.snapshot!("#{vol.name}@s2").clone("#{fs.name}/c2")
      vol.dependents.should eq({"#{vol.name}@s1" => [c1.name], "#{vol.name}@s2" => [c2.name]})

      vol.rollback_blockers("s3").should be_empty
      vol.rollback_blockers("s1").keys.should eq(["#{vol.name}@s2"])
      vol.rollback_blockers("s2").should be_empty

      # A deferred destroy of a pinned snapshot only hides it.
      s1.destroy(defer: true)
      FreeBSD::ZFS.snapshot!("#{vol.name}@s1").pending_delete?.should be_true

      moved = vol.release_dependents
      moved.map(&.snapshot_name).sort!.should eq(%w[s1 s2])
      moved.map(&.dataset_name).uniq!.should eq([c2.name])
      vol.dependents.should be_empty
      FreeBSD::ZFS.volume(vol.name).destroy(recursive: true)
      FreeBSD::ZFS.exists?(vol.name).should be_false
    end
  end

  it "refuses to promote over a snapshot name clash" do
    pending!("requires root") unless ZFS_ROOT
    with_test_fs("clash") do |fs|
      vol = FreeBSD::ZFS.create_volume("#{fs.name}/v", "4M", sparse: true)
      snap = vol.snapshot("a")
      clone = snap.clone("#{fs.name}/c")
      clone.as(FreeBSD::ZFS::Volume).snapshot("a")
      expect_raises(FreeBSD::ZFS::ExistsError, /conflicting/) { vol.release_dependents }
      vol.dependents.keys.should eq(["#{vol.name}@a"])
    end
  end
end
