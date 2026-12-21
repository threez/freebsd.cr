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
