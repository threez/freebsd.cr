require "./spec_helper"

private alias CI = FreeBSD::CloudInit

# Runs a command and returns its stdout; raises when it fails.
private def run(command : String, args : Array(String)) : String
  output = IO::Memory.new
  error = IO::Memory.new
  status = Process.run(command, args, output: output, error: error)
  raise "#{command} #{args.join(' ')} failed: #{error}" unless status.success?
  output.to_s.strip
end

# Root-only (CI): attaches the seed ISO with mdconfig(8), mounts it like the
# nuageinit rc script does and reads the files back.
describe "FreeBSD::CloudInit::Seed (root)" do
  it "mounts as /dev/iso9660/cidata with Rock Ridge file names" do
    pending!("requires root") unless CLOUD_INIT_ROOT
    with_tmpdir do |dir|
      data = CI::UserData.new
      data.hostname = "vm0"
      iso = File.join(dir, "seed.iso")
      CI::Seed.new(CI::MetaData.new("iid-1", local_hostname: "vm0"), data).write_file(iso)

      unit = run("/sbin/mdconfig", ["-a", "-t", "vnode", "-f", iso])
      mountpoint = File.join(dir, "mnt")
      Dir.mkdir_p(mountpoint)
      begin
        run("/usr/sbin/fstyp", ["/dev/#{unit}"]).should eq("cd9660")
        run("/sbin/mount_cd9660", ["/dev/#{unit}", mountpoint])
        Dir.children(mountpoint).sort!.should eq(["meta-data", "user-data"])
        File.read(File.join(mountpoint, "meta-data")).should contain("instance-id: iid-1")
        File.read(File.join(mountpoint, "user-data")).should start_with("#cloud-config\n")
        # glabel exposes the label (upper case, as stored in the volume
        # descriptor) the way the rc script globs for it.
        Dir.glob("/dev/iso9660/[cC][iI][dD][aA][tT][aA]").should_not be_empty
      ensure
        Process.run("/sbin/umount", [mountpoint], error: Process::Redirect::Close)
        run("/sbin/mdconfig", ["-d", "-u", unit])
      end
    end
  end
end
