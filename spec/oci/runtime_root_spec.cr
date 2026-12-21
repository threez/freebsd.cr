require "./spec_helper"
require "file_utils"

private alias O = FreeBSD::OCI

# Root-only (CI): runs real jails from a tiny rootfs of /rescue binaries.
#
# /rescue is one static crunched binary hard-linked under many names, so
# the rootfs holds one 20 MB copy plus links. Every example removes the
# jail, mounts, devfs ruleset, rctl rules and files it made in `ensure`.

private RESCUE_TOOLS = %w[sh sleep id hostname ls cat]

private def build_rootfs(dir : String) : String
  rootfs = File.join(dir, "rootfs")
  %w[bin dev tmp work data].each { |name| Dir.mkdir_p(File.join(rootfs, name)) }
  File.copy("/rescue/sh", File.join(rootfs, "bin", "sh"))
  File.chmod(File.join(rootfs, "bin", "sh"), 0o755)
  RESCUE_TOOLS.each do |tool|
    next if tool == "sh"
    File.link(File.join(rootfs, "bin", "sh"), File.join(rootfs, "bin", tool))
  end
  rootfs
end

# Writes config.json for a bundle whose process runs *args*.
private def write_bundle(dir : String, args : Array(String), process_extra : String = "", extra : String = "") : String
  host_data = File.join(dir, "hostdata")
  Dir.mkdir_p(host_data)
  File.write(File.join(host_data, "hello.txt"), "from the host\n")
  config = <<-JSON
    {
      "ociVersion": "1.1.0",
      "process": {"args": #{args.to_json}, "env": ["PATH=/bin", "FOO=bar"], "cwd": "/"#{process_extra}},
      "root": {"path": "rootfs"},
      "hostname": "oci-test",
      "mounts": [
        {"destination": "/dev", "type": "devfs"},
        {"destination": "/tmp", "type": "tmpfs", "options": ["size=1m", "mode=1777"]},
        {"destination": "/data", "type": "bind", "source": "hostdata", "options": ["rbind", "ro"]}
      ],
      "freebsd": {"devfs": {"include": 0, "rules": ["path '*' hide", "path null unhide", "path zero unhide"]}}#{extra}
    }
    JSON
  File.write(File.join(dir, "config.json"), config)
  dir
end

private def with_bundle(args : Array(String), process_extra : String = "", extra : String = "", & : String, String, O::Runtime ->)
  dir = File.join(Dir.tempdir, "oci-root-spec-#{Process.pid}-#{Random::Secure.hex(3)}")
  Dir.mkdir_p(dir)
  File.chmod(dir, 0o755)
  runtime = O::Runtime.new(File.join(dir, "state"), O::Policy.new(devfs_rules: true))
  id = "ocispec-#{Random::Secure.hex(3)}"
  rootfs = build_rootfs(dir)
  write_bundle(dir, args, process_extra, extra)
  begin
    yield id, dir, runtime
  ensure
    (runtime.delete(id, force: true) rescue nil)
    # Mounts left behind by a failed delete would make rm_rf recurse into the host.
    %w[dev tmp data].each do |name|
      path = File.join(rootfs, name)
      FreeBSD::Mount.unmount(path, force: true) rescue nil if FreeBSD::Mount.mounted?(path)
    end
    FileUtils.rm_rf(dir)
  end
end

describe "FreeBSD::OCI::Runtime (root)" do
  it "runs a container from create to delete" do
    pending!("requires root") unless OCI_ROOT
    with_bundle(["/bin/sleep", "30"]) do |id, dir, runtime|
      rootfs = File.join(dir, "rootfs")

      state = runtime.create(id, dir)
      state.status.should eq(O::Status::Created)
      state.pid.should eq(0)
      state.warnings.should eq([] of String)
      handle = FreeBSD::Jail.find!(id)
      handle.jid.should eq(state.jid)
      handle.path.should end_with("/rootfs")
      handle.hostname.should eq("oci-test")
      handle.persist?.should be_true
      handle.processes.should be_empty

      # mounts, devfs ruleset (hiding everything but null and zero)
      state.mounts.should eq(["#{rootfs}/dev", "#{rootfs}/tmp", "#{rootfs}/data"])
      state.mounts.each { |path| FreeBSD::Mount.mounted?(path).should be_true }
      File.read(File.join(rootfs, "data", "hello.txt")).should eq("from the host\n")
      expect_raises(File::Error) { File.write(File.join(rootfs, "data", "x"), "no") }
      nodes = Dir.children(File.join(rootfs, "dev")).sort
      nodes.should contain("null")
      nodes.should contain("zero")
      nodes.should_not contain("kmem")
      ruleset = state.devfs_ruleset.not_nil!
      FreeBSD::Devfs.rulesets.map(&.number).should contain(ruleset)

      runtime.state(id).status.should eq(O::Status::Created)
      expect_raises(O::AlreadyExistsError) { runtime.create(id, dir) }
      expect_raises(O::StatusError, /created, running required|is created/) { runtime.kill(id) }
      runtime.list.map(&.id).should eq([id])

      state = runtime.start(id)
      state.status.should eq(O::Status::Running)
      state.pid.should be > 0
      expect_raises(O::StatusError) { runtime.start(id) }
      LibC.kill(state.pid, 0).should eq(0)
      handle.processes.map(&.pid).should contain(state.pid)
      expect_raises(O::StatusError) { runtime.delete(id) }

      runtime.kill(id, "TERM")
      runtime.wait_stopped(id, 10.seconds).should be_true
      runtime.state(id).status.should eq(O::Status::Stopped)
      FreeBSD::Jail.find(id).should_not be_nil # a stopped container keeps its jail
      expect_raises(O::StatusError, /stopped, running required/) { runtime.kill(id) }

      runtime.delete(id)
      FreeBSD::Jail.find(id).should be_nil
      state.mounts.each { |path| FreeBSD::Mount.mounted?(path).should be_false }
      FreeBSD::Devfs.rulesets.map(&.number).should_not contain(ruleset)
      Dir.exists?(File.join(dir, "state", id)).should be_false
      runtime.list.should be_empty
    end
  end

  it "runs the process with its environment, hostname and mounts" do
    pending!("requires root") unless OCI_ROOT
    script = "echo $FOO > /tmp/out; hostname >> /tmp/out; id -u >> /tmp/out; ls /data >> /tmp/out"
    with_bundle(["/bin/sh", "-c", script]) do |id, dir, runtime|
      runtime.create(id, dir)
      runtime.start(id)
      runtime.wait_stopped(id, 10.seconds).should be_true
      File.read(File.join(dir, "rootfs", "tmp", "out")).should eq("bar\noci-test\n0\nhello.txt\n")
      runtime.delete(id)
    end
  end

  it "runs the process as the configured user with its umask" do
    pending!("requires root") unless OCI_ROOT
    user = %(, "user": {"uid": 65534, "gid": 65533, "umask": 63, "additionalGids": [5]})
    script = "id -u > /work/uid; id -g > /work/gid; id -G > /work/groups; echo > /work/file"
    with_bundle(["/bin/sh", "-c", script], user) do |id, dir, runtime|
      work = File.join(dir, "rootfs", "work")
      File.chown(work, 65534, 65533)
      runtime.create(id, dir)
      runtime.start(id)
      runtime.wait_stopped(id, 10.seconds).should be_true
      File.read(File.join(work, "uid")).should eq("65534\n")
      File.read(File.join(work, "gid")).should eq("65533\n")
      File.read(File.join(work, "groups")).split.should contain("5")
      info = File.info(File.join(work, "file"))
      info.owner_id.should eq("65534")
      info.permissions.value.should eq(0o600)
      runtime.delete(id)
    end
  end

  it "signals every process in the jail with all: true" do
    pending!("requires root") unless OCI_ROOT
    with_bundle(["/bin/sh", "-c", "/bin/sleep 30 & /bin/sleep 30 & wait"]) do |id, dir, runtime|
      runtime.create(id, dir)
      runtime.start(id)
      jail = FreeBSD::Jail.find!(id)
      deadline = Time.instant + 5.seconds
      while jail.processes.size < 3 && Time.instant < deadline
        sleep 50.milliseconds
      end
      jail.processes.size.should eq(3)
      runtime.kill(id, Signal::KILL, all: true)
      runtime.wait_stopped(id, 10.seconds).should be_true
      runtime.delete(id)
    end
  end

  it "force-deletes a running container" do
    pending!("requires root") unless OCI_ROOT
    with_bundle(["/bin/sleep", "30"]) do |id, dir, runtime|
      state = runtime.create(id, dir)
      runtime.start(id)
      runtime.delete(id, force: true)
      FreeBSD::Jail.find(id).should be_nil
      state.mounts.each { |path| FreeBSD::Mount.mounted?(path).should be_false }
    end
  end

  it "reports a command that cannot be executed and stays created" do
    pending!("requires root") unless OCI_ROOT
    with_bundle(["/bin/nonexistent"]) do |id, dir, runtime|
      runtime.create(id, dir)
      expect_raises(FreeBSD::Jail::Error) { runtime.start(id) }
      runtime.state(id).status.should eq(O::Status::Created)
      runtime.delete(id)
    end
  end

  it "limits the jail with rctl from resources" do
    pending!("requires root") unless OCI_ROOT
    pending!("rctl is not enabled (kern.racct.enable)") unless FreeBSD::Rctl.enabled?
    resources = %(, "linux": {"resources": {"pids": {"limit": 50}, "memory": {"limit": 1073741824}}})
    with_bundle(["/bin/sleep", "30"], "", resources) do |id, dir, runtime|
      state = runtime.create(id, dir)
      state.rctl?.should be_true
      rules = FreeBSD::Rctl.rules(FreeBSD::Rctl.jail(id)).map(&.to_s)
      rules.should contain("jail:#{id}:maxproc:deny=50")
      rules.should contain("jail:#{id}:vmemoryuse:deny=1073741824")
      runtime.delete(id)
      FreeBSD::Rctl.rules(FreeBSD::Rctl.jail(id)).should be_empty
    end
  end

  it "undoes everything when create fails halfway" do
    pending!("requires root") unless OCI_ROOT
    with_bundle(["/bin/sleep", "30"]) do |id, dir, runtime|
      # Break the last mount: nullfs from a directory that does not exist.
      config = File.read(File.join(dir, "config.json")).sub("hostdata", "no-such-dir")
      File.write(File.join(dir, "config.json"), config)
      expect_raises(FreeBSD::Mount::Error) { runtime.create(id, dir) }
      FreeBSD::Jail.find(id).should be_nil
      %w[dev tmp data].each { |name| FreeBSD::Mount.mounted?(File.join(dir, "rootfs", name)).should be_false }
      Dir.exists?(File.join(dir, "state", id)).should be_false
    end
  end

  it "refuses a mount destination that is a symlink out of the root" do
    pending!("requires root") unless OCI_ROOT
    with_bundle(["/bin/sleep", "30"]) do |id, dir, runtime|
      File.symlink("/etc", File.join(dir, "rootfs", "work", "escape"))
      config = File.read(File.join(dir, "config.json")).sub("/data", "/work/escape")
      File.write(File.join(dir, "config.json"), config)
      expect_raises(O::InvalidConfigError, /symlink/) { runtime.create(id, dir) }
      FreeBSD::Jail.find(id).should be_nil
    end
  end

  it "does not touch a foreign jail that already has the container's id as its name (JAIL-3)" do
    pending!("requires root") unless OCI_ROOT
    with_bundle(["/bin/sleep", "30"]) do |id, dir, runtime|
      foreign = FreeBSD::Jail.create({"name" => id, "path" => "/"} of String => FreeBSD::Jail::Value)
      begin
        expect_raises(O::AlreadyExistsError) { runtime.create(id, dir) }
        FreeBSD::Jail.find(id).try(&.jid).should eq(foreign.jid)
        Dir.exists?(File.join(dir, "state", id)).should be_false
        # A stale state of an earlier container with that name never removes it either.
        state = O::State.new("1.0.2", id, O::Status::Created, dir, id)
        state.jid = foreign.jid + 1000
        Dir.mkdir_p(File.join(dir, "state", id))
        File.write(File.join(dir, "state", id, "state.json"), state.to_json)
        runtime.delete(id)
        FreeBSD::Jail.find(id).try(&.jid).should eq(foreign.jid)
      ensure
        foreign.remove rescue nil
      end
    end
  end
end
