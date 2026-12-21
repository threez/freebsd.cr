require "./spec_helper"

describe "FreeBSD::ExtAttr hardening" do
  it "refuses a NUL byte in the path or the attribute name" do
    {% if flag?(:freebsd) %}
      ns = FreeBSD::ExtAttr::Namespace::User
      expect_raises(ArgumentError, /NUL/) { FreeBSD::ExtAttr.get?("/tmp/a\0b", ns, "x") }
      expect_raises(ArgumentError, /NUL/) { FreeBSD::ExtAttr.get?("/tmp", ns, "x\0y") }
      expect_raises(ArgumentError, /NUL/) { FreeBSD::ExtAttr.set("/tmp", ns, "x\0y", "v") }
      expect_raises(ArgumentError, /NUL/) { FreeBSD::ExtAttr.list("/tmp/a\0b", ns) }
      expect_raises(ArgumentError, /NUL/) { FreeBSD::ExtAttr.delete?("/tmp", ns, "a\0b") }
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end
end
