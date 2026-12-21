require "./spec_helper"

describe "FreeBSD::ACL hardening" do
  it "refuses a NUL byte in a path or ACL text" do
    {% if flag?(:freebsd) %}
      expect_raises(ArgumentError, /NUL/) { FreeBSD::ACL.get("/tmp/a\0b") }
      expect_raises(ArgumentError, /NUL/) { FreeBSD::ACL.extended?("/tmp/a\0b") }
      expect_raises(ArgumentError, /NUL/) { FreeBSD::ACL.parse("user::rw-,group::r--\0,other::r--") }
      expect_raises(ArgumentError, /NUL/) { FreeBSD::ACL.delete("/tmp/a\0b") }
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end

  it "does not follow a symlink in the last component by default (FS-7)" do
    {% if flag?(:freebsd) %}
      with_acl_file do |path|
        pending!("no ACLs on the file system of #{Dir.tempdir}") if FreeBSD::ACL.supported_types(path).empty?
        File.chmod(path, 0o644)
        link = path + ".link"
        File.symlink(path, link)
        before = FreeBSD::ACL.get(path)
        # the default acts on the link itself: never on the target
        begin
          FreeBSD::ACL.set(link, FreeBSD::ACL.from_mode(0o600))
        rescue FreeBSD::ACL::Error
          # a symlink keeps no ACL
        end
        File.info(path).permissions.value.should eq(0o644)
        FreeBSD::ACL.get(path).should eq(before)
        FreeBSD::ACL.get?(link, follow: true).should eq(before)
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end

  it "never reads more entries than the struct holds" do
    {% if flag?(:freebsd) %}
      handle = LibACL.acl_init(LibACL::ACL_MAX_ENTRIES)
      begin
        acl = handle.as(LibACL::Acl*)
        acl.value.cnt = 100_000_u32 # a hostile or buggy count
        FreeBSD::ACL::Native.read(handle).size.should eq(LibACL::ACL_MAX_ENTRIES)
      ensure
        LibACL.acl_free(handle.as(Void*))
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end
end
