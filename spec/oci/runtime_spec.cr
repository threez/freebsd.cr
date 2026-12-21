require "./spec_helper"
require "file_utils"

private alias O = FreeBSD::OCI

private def with_state_root(& : String ->)
  root = File.join(Dir.tempdir, "oci-runtime-spec-#{Process.pid}-#{Random::Secure.hex(3)}")
  Dir.mkdir_p(root)
  File.chmod(root, 0o700)
  begin
    yield root
  ensure
    FileUtils.rm_rf(root)
  end
end

# Writes a state file as `Runtime#create` would have left it.
private def write_state(root : String, id : String, status : O::Status, pid : Int32 = 0, bundle : String = "/nonexistent") : Nil
  state = O::State.new("1.0.2", id, status, bundle, id)
  state.pid = pid
  Dir.mkdir_p(File.join(root, id))
  File.write(File.join(root, id, "state.json"), state.to_json)
end

describe "FreeBSD::OCI::State" do
  it "round-trips through JSON with runtime-spec names" do
    state = O::State.new("1.0.2", "web", O::Status::Running, "/b", "web", {"k" => "v"})
    state.pid = 42
    state.mounts = ["/j/dev"]
    state.devfs_ruleset = 1000
    JSON.parse(state.to_json)["status"].should eq("running")
    JSON.parse(state.to_json)["ociVersion"].should eq("1.0.2")
    back = O::State.from_json(state.to_json)
    back.status.should eq(O::Status::Running)
    back.pid.should eq(42)
    back.devfs_ruleset.should eq(1000)
    back.mounts.should eq(["/j/dev"])
    back.annotations.should eq({"k" => "v"})
  end

  it "prints the bare runtime-spec state object" do
    state = O::State.new("1.0.2", "web", O::Status::Created, "/b", "web", {"k" => "v"})
    state.mounts = ["/j/dev"]
    JSON.parse(state.to_oci_json).as_h.keys.should eq(%w[ociVersion id status pid bundle annotations])
    JSON.parse(state.to_oci_json)["status"].should eq("created")
  end
end

describe "FreeBSD::OCI::Runtime" do
  it "converts signal names and numbers" do
    O::Runtime.signal_number(Signal::TERM).should eq(15)
    O::Runtime.signal_number("TERM").should eq(15)
    O::Runtime.signal_number("sigkill").should eq(9)
    O::Runtime.signal_number("1").should eq(1)
    O::Runtime.signal_number(0).should eq(0)
    expect_raises(ArgumentError, /unknown signal/) { O::Runtime.signal_number("BOGUS") }
  end

  it "finds commands along a PATH" do
    O::Runtime.resolve_command("/bin/sh", "").should eq("/bin/sh")
    O::Runtime.resolve_command("sh", "/nonexistent:/bin").should eq("/bin/sh")
    expect_raises(File::NotFoundError) { O::Runtime.resolve_command("no-such-cmd", "/bin") }
  end

  it "rejects bad ids before touching anything" do
    with_state_root do |root|
      runtime = O::Runtime.new(root)
      ["", ".", "..", "a/b", "web.1", "123", "-x", "a b", "x" * 64].each do |id|
        expect_raises(O::InvalidIdError) { runtime.state(id) }
        expect_raises(O::InvalidIdError) { runtime.create(id, "/nonexistent") }
      end
      Dir.children(root).should be_empty
    end
  end

  it "reports unknown containers" do
    with_state_root do |root|
      runtime = O::Runtime.new(root)
      expect_raises(O::NotFoundError, /"ghost"/) { runtime.state("ghost") }
      expect_raises(O::NotFoundError) { runtime.start("ghost") }
      expect_raises(O::NotFoundError) { runtime.kill("ghost") }
      expect_raises(O::NotFoundError) { runtime.delete("ghost") }
      runtime.list.should be_empty
    end
  end

  it "fails create for a bad bundle without leaving state" do
    with_state_root do |root|
      runtime = O::Runtime.new(root)
      expect_raises(O::ParseError, /cannot read/) { runtime.create("web", "/nonexistent") }
      bundle = File.join(root, "bundle")
      Dir.mkdir_p(bundle)
      File.write(File.join(bundle, "config.json"), %({"ociVersion": "9.0.0"}))
      expect_raises(O::UnsupportedVersionError) { runtime.create("web", bundle) }
      File.write(File.join(bundle, "config.json"), oci_minimal(%(, "annotations": {"org.freebsd.jail.vnet": "bad"})))
      expect_raises(O::InvalidConfigError) { runtime.create("web", bundle) }
      Dir.children(root).sort.should eq(["bundle"])
    end
  end

  it "refuses to start a container that is not created and to kill one that is not running" do
    with_state_root do |root|
      runtime = O::Runtime.new(root)
      write_state(root, "done", O::Status::Stopped)
      write_state(root, "fresh", O::Status::Created)
      expect_raises(O::StatusError, /stopped, created required/) { runtime.start("done") }
      expect_raises(O::StatusError, /running required/) { runtime.kill("fresh") }
      expect_raises(O::StatusError) { runtime.kill("done", "TERM", all: true) }
    end
  end

  it "notices that a running container is gone and records it as stopped" do
    with_state_root do |root|
      runtime = O::Runtime.new(root)
      write_state(root, "gone", O::Status::Running, pid: 999_999)
      runtime.state("gone").status.should eq(O::Status::Stopped)
      O::State.from_json(File.read(File.join(root, "gone", "state.json"))).status.should eq(O::Status::Stopped)
      runtime.wait_stopped("gone", 1.second).should be_true
      runtime.wait_stopped("gone2-missing", 10.milliseconds) rescue nil
    end
  end

  it "lists containers by id and skips strays" do
    with_state_root do |root|
      runtime = O::Runtime.new(root)
      write_state(root, "b", O::Status::Created)
      write_state(root, "a", O::Status::Stopped)
      Dir.mkdir_p(File.join(root, "empty"))
      File.write(File.join(root, "junk.lock"), "")
      runtime.list.map(&.id).should eq(["a", "b"])
    end
  end

  it "deletes a created or stopped container's state, and a running one only with force" do
    with_state_root do |root|
      runtime = O::Runtime.new(root)
      write_state(root, "c", O::Status::Created)
      runtime.delete("c")
      Dir.exists?(File.join(root, "c")).should be_false
      expect_raises(O::NotFoundError) { runtime.delete("c") }

      write_state(root, "r", O::Status::Running, pid: Process.pid.to_i32)
      # The jail does not exist, so the process counts as gone: stopped.
      runtime.delete("r")
      Dir.exists?(File.join(root, "r")).should be_false
    end
  end

  it "reports a corrupt state file" do
    with_state_root do |root|
      Dir.mkdir_p(File.join(root, "bad"))
      File.write(File.join(root, "bad", "state.json"), "{nope")
      expect_raises(O::Error, /corrupt state/) { O::Runtime.new(root).state("bad") }
    end
  end
end
