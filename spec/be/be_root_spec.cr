require "./spec_helper"

private alias B = FreeBSD::BE

# Root-only (CI): runs libbe against a file-backed pool laid out as
# `<pool>/ROOT/<name>`. Self-skips (pending) unless root and unless libbe
# accepts the host (it requires a ZFS boot environment as `/`).
describe "FreeBSD::BE (root)" do
  it "lists boot environments like bectl" do
    with_be_pool do |root, _pool, _dir|
      open_be_or_pend(root) do |be|
        be.root.should eq(root)
        be.dataset("default").should eq("#{root}/default")
        entries = be.list
        entries.map(&.name).should eq(["default"])
        entry = entries.first
        entry.dataset.should eq("#{root}/default")
        # zfs shows the property below the pool's alternate root
        entry.mountpoint.should eq(File.join(_dir, "alt"))
        entry.created.should_not be_nil
        entry.used.should_not be_nil
        be.exists?("default").should be_true
        be.exists?("nope").should be_false
        be["default"].should eq(entry)
        be["nope"]?.should be_nil
        expect_raises(B::NotFoundError) { be["nope"] }
        be.valid_name?("fine-name").should be_true
        be.valid_name?("a/b").should be_false

        # Cross-check with bectl(8): same names, in the same order.
        rows = be_cmd("bectl", "-r", root, "list", "-H").lines.map(&.split('\t'))
        rows.map(&.first).should eq(entries.map(&.name))
      end
    end
  end

  it "creates, snapshots, renames and destroys" do
    with_be_pool do |root, _pool, _dir|
      open_be_or_pend(root) do |be|
        be.create("one", from: "default")
        be.exists?("one").should be_true
        be["one"].origin.should_not be_nil
        expect_raises(B::ExistsError) { be.create("one", from: "default") }
        expect_raises(B::InvalidNameError) { be.create("bad/name", from: "default") }
        expect_raises(B::NotFoundError) { be.create("x", from: "missing") }

        snap = be.snapshot("one", "before")
        snap.should end_with("one@before")
        be.snapshots("one").map(&.name).any?(&.ends_with?("one@before")).should be_true
        auto = be.snapshot("one")
        be.auto_snapshot_name?(auto.partition('@').last).should be_true

        be.create("from-snap", snapshot: "one@before")
        be.create("from-snap-shallow", snapshot: "one@before", depth: 0)
        be.create("from-snap-spec", from: "one@before")
        be.create("empty", empty: true)
        be.list.map(&.name).sort!.should eq(["default", "empty", "from-snap", "from-snap-shallow", "from-snap-spec", "one"])
        be_cmd("zfs", "list", "-H", "-o", "name", "-r", root).lines.should contain("#{root}/from-snap")

        be.rename("one", "uno")
        be.exists?("uno").should be_true
        be.list.map(&.name).should contain("uno")
        be.list.map(&.name).should_not contain("one")
        expect_raises(B::NotFoundError) { be.rename("one", "two") }

        %w[from-snap from-snap-shallow from-snap-spec empty].each { |name| be.destroy(name) }
        be.destroy("uno", origin: true)
        be.list.map(&.name).should eq(["default"])
        expect_raises(B::NotFoundError) { be.destroy("uno") }
      end
    end
  end

  it "activates, temporarily and permanently, and deactivates" do
    with_be_pool do |root, pool, _dir|
      open_be_or_pend(root) do |be|
        be.create("next", from: "default")
        be.activate("next")
        be["next"].nextboot.should be_true
        be.nextboot_name.should eq("next")
        be_cmd("zpool", "get", "-H", "-o", "value", "bootfs", pool).chomp.should eq("#{root}/next")

        be.activate("default")
        be["default"].nextboot.should be_true
        be["next"].nextboot.should be_false
        be_cmd("zpool", "get", "-H", "-o", "value", "bootfs", pool).chomp.should eq("#{root}/default")

        # (libbe 15.2 refuses a permanent deactivate: bectl has no such
        # command either; `activate` of another BE is the way.)
        # A temporary (boot once) activation is written where the boot
        # loader of the running system reads it, not to the pool, so on a
        # scratch pool it can only be checked not to fail.
        be.activate("next", temporary: true)
        be.deactivate("next", temporary: true)
        be.nextboot_name.should eq("default")
        expect_raises(B::NotFoundError) { be.activate("missing") }
      end
    end
  end

  it "mounts and unmounts a boot environment" do
    with_be_pool do |root, _pool, dir|
      open_be_or_pend(root) do |be|
        at = File.join(dir, "mnt")
        Dir.mkdir_p(at)
        be.mount("default", at: at).should eq(at)
        begin
          File.write(File.join(at, "marker"), "hello")
          be.mounted_at(at).try(&.name).should eq("default")
          be["default"].mounted.should eq(at)
          expect_raises(B::MountedError) { be.mount("default", at: at) }
          expect_raises(B::MountedError) { be.destroy("default") }
        ensure
          be.unmount("default", force: true)
        end
        be.mounted_at(at).should be_nil

        # libbe picks a directory below $TMPDIR when none is given.
        be.with_mounted("default") do |path|
          File.read(File.join(path, "marker")).should eq("hello")
          Dir.exists?(path).should be_true
        end
        be["default"].mounted.should be_nil
      end
    end
  end

  it "exports and imports a boot environment" do
    with_be_pool do |root, _pool, dir|
      open_be_or_pend(root) do |be|
        file = File.join(dir, "default.zfs")
        File.open(file, "w") { |io| be.export("default", io) }
        (File.size(file) > 0).should be_true
        File.open(file) { |io| be.import("copy", io) }
        be.list.map(&.name).should contain("copy")
        be.log_history("freebsd.cr BE spec")
      end
    end
  end
end
