require "./spec_helper"

private alias ACL = FreeBSD::ACL
private alias Perm = FreeBSD::ACL::Permission
private alias Flags = FreeBSD::ACL::EntryFlags

# Runs a base system command, returns its stdout and raises on failure.
private def run_tool(*args : String) : String
  output = IO::Memory.new
  error = IO::Memory.new
  status = Process.run(args[0], args[1..].to_a, output: output, error: error)
  raise "#{args.join(' ')} failed: #{error}" unless status.success?
  output.to_s
end

private def acl_scratch_dir(tag : String) : String
  dir = File.join(Dir.tempdir, "crspec_acl_#{tag}_#{Process.pid}_#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  dir
end

# Root-only (CI): NFSv4 ACLs on a throw-away file-backed ZFS pool, and
# POSIX.1e ACLs on a throw-away UFS filesystem on a memory disk. Both are
# set up and torn down inside each example; a setup that cannot work here
# (no zfs module, no md) makes the example pending.
describe "FreeBSD::ACL (root)" do
  it "inherits NFSv4 ACL entries on a ZFS dataset" do
    pending!("requires root") unless ACL_ROOT
    dir = acl_scratch_dir("zfs")
    pool = "crspecacl#{Process.pid}"
    created = false
    begin
      begin
        run_tool("/sbin/truncate", "-s", "128m", File.join(dir, "pool.img"))
        run_tool("/sbin/zpool", "create", "-f", "-m", File.join(dir, "mnt"), pool, File.join(dir, "pool.img"))
        created = true
      rescue ex
        pending!("cannot create a ZFS pool here: #{ex.message}")
      end
      mnt = File.join(dir, "mnt")
      ACL.nfs4?(mnt).should be_true
      ACL.supported_types(mnt).should eq([ACL::Type::Nfs4])

      share = File.join(mnt, "share")
      Dir.mkdir(share)
      acl = ACL.get(share)
      acl.trivial?.should be_true
      inherit = Flags::FileInherit | Flags::DirectoryInherit
      acl.entries.insert(0, ACL::Entry.nfs4(:allow, :user, Perm.modify_set, id: 65534, flags: inherit))
      acl.entries.insert(1, ACL::Entry.nfs4(:deny, :group, Perm::WriteData | Perm::AppendData, id: 65534, flags: inherit))
      ACL.set(share, acl)
      ACL.extended?(share).should be_true
      ACL.get(share).entries.first.flags.should eq(inherit)
      getfacl_entries(share, ["-n"]).first.should eq("user:65534:rwxpDdaARWc--s:fd-----:allow")

      # a new file and a new directory inherit the entries
      File.write(File.join(share, "child"), "x")
      Dir.mkdir(File.join(share, "subdir"))
      child = ACL.get(File.join(share, "child"))
      child.entries.first.tag.should eq(ACL::Tag::User)
      child.entries.first.id.should eq(65534_u32)
      child.entries.first.flags.inherited?.should be_true
      child.entries.first.flags.file_inherit?.should be_false
      subdir = ACL.get(File.join(share, "subdir"))
      subdir.entries.first.flags.inherited?.should be_true
      subdir.entries.first.flags.directory_inherit?.should be_true

      # the text form of what the kernel returns parses back to it
      ACL.parse(child.to_text(numeric_ids: true).lines.map(&.strip).join(",")).should eq(child)

      ACL.delete(share)
      ACL.get(share).trivial?.should be_true
      ACL.extended?(share).should be_false
    ensure
      Process.run("/sbin/zpool", ["destroy", "-f", pool]) if created
      FileUtils.rm_rf(dir)
    end
  end

  it "sets access and default POSIX.1e ACLs on UFS" do
    pending!("requires root") unless ACL_ROOT
    dir = acl_scratch_dir("ufs")
    unit : String? = nil
    mounted = false
    mnt = File.join(dir, "mnt")
    begin
      begin
        unit = run_tool("/sbin/mdconfig", "-a", "-t", "malloc", "-s", "32m").strip
        run_tool("/sbin/newfs", "-U", "/dev/#{unit}")
        run_tool("/sbin/tunefs", "-a", "enable", "/dev/#{unit}")
        Dir.mkdir_p(mnt)
        run_tool("/sbin/mount", "/dev/#{unit}", mnt)
        mounted = true
      rescue ex
        pending!("cannot make a UFS filesystem here: #{ex.message}")
      end
      ACL.posix1e?(mnt).should be_true
      ACL.nfs4?(mnt).should be_false
      ACL.supported_types(mnt).should eq([ACL::Type::Access, ACL::Type::Default])

      share = File.join(mnt, "share")
      Dir.mkdir(share)
      File.chmod(share, 0o755)
      ACL.get(share).trivial?.should be_true

      access = ACL.parse("user::rwx,user:nobody:r-x,group::r-x,mask::r-x,other::---")
      default = ACL.parse("user::rwx,user:nobody:rw-,group::r-x,mask::rwx,other::---")
      ACL.set(share, access)
      ACL.set(share, default, ACL::Type::Default)
      ACL.get(share).should eq(access)
      ACL.get(share, ACL::Type::Default).should eq(default)
      ACL.extended?(share).should be_true
      getfacl_entries(share, ["-n"]).should eq(access.to_text(numeric_ids: true).lines.map(&.strip))
      getfacl_entries(share, ["-dn"]).should eq(default.to_text(numeric_ids: true).lines.map(&.strip))

      # a file created below gets the default ACL as its access ACL
      File.write(File.join(share, "child"), "x")
      child = ACL.get(File.join(share, "child"))
      child.find_entry(:user, 65534).not_nil!.permissions.should eq(Perm::Read | Perm::Write)

      expect_raises(ACL::NotSupportedError, /NFSv4/) { ACL.get(share, ACL::Type::Nfs4) }
      expect_raises(ACL::InvalidError) { ACL.set(share, ACL::List.new([ACL::Entry.posix(:user_obj, Perm::Read)])) }

      ACL.delete(share, ACL::Type::Default)
      ACL.get(share, ACL::Type::Default).size.should eq(0)
      ACL.delete(share)
      ACL.get(share).trivial?.should be_true
      ACL.extended?(share).should be_false
    ensure
      Process.run("/sbin/umount", ["-f", mnt]) if mounted
      Process.run("/sbin/mdconfig", ["-d", "-u", unit.not_nil!, "-o", "force"]) if unit
      FileUtils.rm_rf(dir)
    end
  end
end
