require "./spec_helper"

private alias ACL = FreeBSD::ACL
private alias Perm = FreeBSD::ACL::Permission
private alias Flags = FreeBSD::ACL::EntryFlags

private macro freebsd_only
  {% unless flag?(:freebsd) %}
    pending!("FreeBSD only")
  {% end %}
end

describe FreeBSD::ACL do
  describe "entries and permission sets (pure Crystal)" do
    it "builds POSIX.1e and NFSv4 entries" do
      posix = ACL::Entry.posix(:user, Perm.posix(read: true, execute: true), id: 1001)
      posix.tag.should eq(ACL::Tag::User)
      posix.id.should eq(1001_u32)
      posix.nfs4?.should be_false
      posix.permissions.should eq(Perm::Read | Perm::Execute)

      nfs4 = ACL::Entry.nfs4(:allow, :group, Perm.read_set, id: 20, flags: Flags::FileInherit | Flags::DirectoryInherit)
      nfs4.nfs4?.should be_true
      nfs4.type.should eq(ACL::EntryType::Allow)
      nfs4.permission_letters.should eq("r-----a-R-c---")
      nfs4.flag_letters.should eq("fd-----")
    end

    it "describes the NFSv4 permission sets like <sys/acl.h>" do
      Perm.full_set.value.should eq(0xfff9_u32) # ACL_FULL_SET
      Perm.modify_set.should eq(Perm.full_set & ~(Perm::WriteAcl | Perm::WriteOwner))
      Perm.read_set.value.should eq(0x8_u32 | 0x40 | 0x200 | 0x1000)
      Perm.write_set.value.should eq(0x10_u32 | 0x20 | 0x80 | 0x400)
    end

    it "tells the tags that carry an id" do
      ACL::Tag::User.qualified?.should be_true
      ACL::Tag::Group.qualified?.should be_true
      ACL::Tag::Mask.qualified?.should be_false
      ACL::Tag::Everyone.qualified?.should be_false
    end

    it "infers the brand of a list" do
      ACL::List.new.brand.should eq(ACL::Brand::Unknown)
      ACL::List.new([ACL::Entry.posix(:user_obj, Perm::Read)]).brand.should eq(ACL::Brand::Posix)
      ACL::List.new([ACL::Entry.nfs4(:deny, :everyone, Perm::ReadData)]).brand.should eq(ACL::Brand::Nfs4)
    end
  end

  describe "text forms and conversion (libc, no file system)" do
    it "parses and writes POSIX.1e text" do
      freebsd_only
      acl = ACL.parse("user::rw-,group::r--,user:nobody:rwx,mask::rwx,other::r--")
      acl.brand.should eq(ACL::Brand::Posix)
      acl.entries.map(&.tag).should eq([ACL::Tag::UserObj, ACL::Tag::GroupObj, ACL::Tag::User,
                                        ACL::Tag::Mask, ACL::Tag::Other])
      user = acl.find_entry(:user).not_nil!
      user.id.should eq(65534_u32)
      user.permissions.should eq(Perm::Read | Perm::Write | Perm::Execute)
      acl.find_entry(:user_obj).not_nil!.id.should be_nil
      acl.find_entry(:other).not_nil!.permissions.should eq(Perm::Read)
      acl.valid?.should be_true
      acl.trivial?.should be_false
      acl.mode.should be_nil

      text = acl.to_text(numeric_ids: true)
      text.should eq("user::rw-\ngroup::r--\nuser:65534:rwx\nmask::rwx\nother::r--\n")
      acl.to_text(append_id: true).should contain("user:nobody:rwx")
      ACL.parse(text).should eq(acl)
      acl.to_s.should eq(acl.to_text)
    end

    it "parses and writes NFSv4 text, compact and verbose" do
      freebsd_only
      acl = ACL.parse("owner@:rwxp::allow,user:nobody:r:fd:allow,everyone@:r-x---::deny")
      acl.brand.should eq(ACL::Brand::Nfs4)
      acl.size.should eq(3)
      owner, user, everyone = acl.entries
      owner.tag.should eq(ACL::Tag::UserObj)
      owner.permissions.should eq(Perm::ReadData | Perm::WriteData | Perm::Execute | Perm::AppendData)
      owner.type.should eq(ACL::EntryType::Allow)
      user.id.should eq(65534_u32)
      user.flags.should eq(Flags::FileInherit | Flags::DirectoryInherit)
      user.permission_letters.should eq("r-------------")
      user.flag_letters.should eq("fd-----")
      everyone.tag.should eq(ACL::Tag::Everyone)
      everyone.type.should eq(ACL::EntryType::Deny)

      compact = acl.to_text(numeric_ids: true).lines.map(&.strip)
      compact[0].should eq("owner@:rwxp----------:-------:allow")
      compact[1].should eq("user:65534:r-------------:fd-----:allow")
      acl.to_text(verbose: true).should contain("read_data/write_data/execute/append_data::allow")
      ACL.parse(compact.join(",")).should eq(acl)
      ACL.parse(acl.to_text(verbose: true).lines.map(&.strip).join(",")).should eq(acl)
    end

    it "round-trips entries through libc's representation" do
      freebsd_only
      entries = [
        ACL::Entry.nfs4(:allow, :user_obj, Perm.full_set),
        ACL::Entry.nfs4(:deny, :user, Perm::WriteData | Perm::AppendData, id: 1234),
        ACL::Entry.nfs4(:audit, :group, Perm::ReadData, id: 77, flags: Flags::SuccessfulAccess | Flags::FailedAccess),
        ACL::Entry.nfs4(:allow, :group_obj, Perm.read_set, flags: Flags::InheritOnly | Flags::FileInherit),
        ACL::Entry.nfs4(:allow, :everyone, Perm.read_set),
      ]
      list = ACL::List.new(entries)
      expect_raises(ACL::NotSupportedError) { list.valid? }
      reread = ACL.parse(list.to_text(numeric_ids: true).lines.map(&.strip).join(","))
      reread.entries.should eq(entries)
      reread.brand.should eq(ACL::Brand::Nfs4)
    end

    it "converts modes and detects trivial ACLs" do
      freebsd_only
      acl = ACL.from_mode(0o640)
      acl.brand.should eq(ACL::Brand::Posix)
      acl.trivial?.should be_true
      acl.mode.should eq(0o640_u32)
      acl.to_text.should eq("user::rw-\ngroup::r--\nother::---\n")
      ACL.from_mode(0o10755).mode.should eq(0o755_u32)

      extended = ACL.parse("user::rw-,user:nobody:r--,group::r--,mask::rw-,other::r--")
      extended.trivial?.should be_false
      extended.strip.trivial?.should be_true
      extended.strip.entries.map(&.tag).should eq([ACL::Tag::UserObj, ACL::Tag::GroupObj, ACL::Tag::Other])
    end

    it "validates and recalculates the mask" do
      freebsd_only
      incomplete = ACL::List.new([ACL::Entry.posix(:user_obj, Perm::Read)])
      incomplete.valid?.should be_false

      acl = ACL.parse("user::rw-,user:nobody:rwx,group::r--,mask::---,other::r--")
      acl.with_calculated_mask.find_entry(:mask).not_nil!.permissions.should eq(Perm::Read | Perm::Write | Perm::Execute)
      acl.with_calculated_mask.valid?.should be_true
    end

    it "raises InvalidError for text it does not understand" do
      freebsd_only
      expect_raises(ACL::InvalidError, /acl_from_text/) { ACL.parse("garbage") }
      expect_raises(ACL::InvalidError) { ACL::List.new.to_text }
    end
  end

  describe "on files" do
    it "reads the ACL of a file like getfacl(1)" do
      freebsd_only
      with_acl_file do |path|
        types = ACL.supported_types(path)
        pending!("no ACLs on the file system of #{Dir.tempdir}") if types.empty?
        acl = ACL.get(path)
        acl.trivial?.should be_true
        ACL.extended?(path).should be_false
        if ACL.nfs4?(path)
          types.should eq([ACL::Type::Nfs4])
          acl.brand.should eq(ACL::Brand::Nfs4)
          acl.to_text.lines.map(&.strip).should eq(getfacl_entries(path))
          acl.to_text(verbose: true).lines.map(&.strip).should eq(getfacl_entries(path, ["-v"]))
          ACL.get(File.open(path), ACL::Type::Nfs4).should eq(acl)
        else
          ACL.posix1e?(path).should be_true
          acl.brand.should eq(ACL::Brand::Posix)
          acl.to_text.lines.map(&.strip).should eq(getfacl_entries(path))
        end
      end
    end

    it "sets, replaces and removes an NFSv4 ACL" do
      freebsd_only
      with_acl_file do |path|
        pending!("no NFSv4 ACLs on #{Dir.tempdir}") unless ACL.nfs4?(path)
        acl = ACL.get(path)
        acl.entries.insert(0, ACL::Entry.nfs4(:allow, :user, Perm.modify_set, id: 65534))
        acl.entries.insert(1, ACL::Entry.nfs4(:deny, :group, Perm::WriteData, id: 65534))
        ACL.set(path, acl)

        again = ACL.get(path)
        again.size.should eq(5)
        again.entries[0].should eq(acl.entries[0])
        again.entries[1].tag.should eq(ACL::Tag::Group)
        again.entries[1].type.should eq(ACL::EntryType::Deny)
        again.trivial?.should be_false
        ACL.extended?(path).should be_true
        getfacl_entries(path, ["-n"]).first.should eq("user:65534:rwxpDdaARWc--s:-------:allow")
        getfacl_entries(path, ["-n"]).should eq(again.to_text(numeric_ids: true).lines.map(&.strip))

        # replace by text
        ACL.set(path, ACL.parse("owner@:rw-p--aARWcCos::allow,group@:r-----a-R-c--s::allow,everyone@:r-----a-R-c--s::allow"))
        ACL.get(path).trivial?.should be_true
        ACL.set(path, again)
        ACL.extended?(path).should be_true

        # delete leaves the trivial ACL
        ACL.delete(path)
        ACL.extended?(path).should be_false
        ACL.get(path).trivial?.should be_true
        File.read(path).should eq("data")
      end
    end

    it "sets an ACL through an open file" do
      freebsd_only
      with_acl_file do |path|
        pending!("no NFSv4 ACLs on #{Dir.tempdir}") unless ACL.nfs4?(path)
        File.open(path) do |file|
          acl = ACL.get(file)
          acl.entries.insert(0, ACL::Entry.nfs4(:allow, :user, Perm::ReadData, id: 65534))
          ACL.set(file, acl)
          ACL.get(path).entries.first.id.should eq(65534_u32)
          ACL.delete(file)
          ACL.get(path).trivial?.should be_true
        end
      end
    end

    it "sets a POSIX.1e ACL where the file system keeps them" do
      freebsd_only
      with_acl_file do |path|
        pending!("no POSIX.1e ACLs on #{Dir.tempdir}") unless ACL.posix1e?(path)
        acl = ACL.parse("user::rw-,user:nobody:r--,group::r--,mask::r--,other::---")
        ACL.set(path, acl)
        ACL.get(path).should eq(acl)
        ACL.extended?(path).should be_true
        getfacl_entries(path, ["-n"]).should eq(acl.to_text(numeric_ids: true).lines.map(&.strip))
        ACL.get?(path, ACL::Type::Default).not_nil!.size.should eq(0)
        ACL.delete(path)
        ACL.extended?(path).should be_false
      end
    end

    it "raises typed errors" do
      freebsd_only
      expect_raises(ACL::NotFoundError) { ACL.get("/nonexistent/file") }
      expect_raises(ACL::NotFoundError) { ACL.set("/nonexistent/file", ACL.from_mode(0o644)) }
      expect_raises(ACL::NotFoundError) { ACL.extended?("/nonexistent/file") }
      with_acl_file do |path|
        if ACL.nfs4?(path)
          error = expect_raises(ACL::NotSupportedError, /POSIX.1e/) { ACL.get(path, ACL::Type::Access) }
          error.errno.should_not be_nil
          ACL.get?(path, ACL::Type::Access).should be_nil
          expect_raises(ACL::NotSupportedError) { ACL.set(path, ACL.from_mode(0o644)) }
          # an NFSv4 ACL that the file system refuses: inheritance on a file
          bad = ACL.get(path)
          bad.entries.insert(0, ACL::Entry.nfs4(:allow, :user, Perm::ReadData, id: 65534, flags: Flags::FileInherit))
          expect_raises(ACL::InvalidError) { ACL.set(path, bad) }
        elsif ACL.posix1e?(path)
          expect_raises(ACL::NotSupportedError, /NFSv4/) { ACL.get(path, ACL::Type::Nfs4) }
        end
      end
    end
  end

  {% unless flag?(:freebsd) %}
    it "raises UnsupportedPlatformError off FreeBSD" do
      expect_raises(ACL::UnsupportedPlatformError) { ACL.get("/") }
    end
  {% end %}
end
