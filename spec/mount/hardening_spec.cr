require "./spec_helper"

describe "FreeBSD::Mount hardening" do
  it "refuses NUL bytes in every string that reaches the kernel" do
    expect_raises(ArgumentError, /NUL/) { FreeBSD::Mount::Spec.new(:tmpfs, "/jails/a\0/../../etc", "tmpfs") }
    expect_raises(ArgumentError, /NUL/) { FreeBSD::Mount::Spec.new("tm\0pfs", "/x", "tmpfs") }
    expect_raises(ArgumentError, /NUL/) { FreeBSD::Mount::Spec.new(:tmpfs, "/x", "tm\0pfs") }
    spec = FreeBSD::Mount::Spec.tmpfs("/x")
    expect_raises(ArgumentError, /NUL/) { spec.option("size\0", "1") }
    expect_raises(ArgumentError, /NUL/) { spec.option("size", "1\0m") }
    {% if flag?(:freebsd) %}
      expect_raises(ArgumentError, /NUL/) { FreeBSD::Mount.unmount("/mnt/a\0b") }
      expect_raises(ArgumentError, /NUL/) { FreeBSD::Mount.of("/mnt/a\0b") }
    {% end %}
  end

  it "does not let an option override the built-in nmount names" do
    spec = FreeBSD::Mount::Spec.nullfs("/data", "/jails/web/data")
    {"fstype", "fspath", "from", "target", "errmsg"}.each do |name|
      expect_raises(ArgumentError, /cannot be overridden/) { spec.option(name, "/etc") }
    end
    expect_raises(ArgumentError) { spec.option("") }
    spec.to_iov_pairs.should eq([{"fstype", "nullfs"}, {"fspath", "/jails/web/data"}, {"target", "/data"}])
  end

  it "requires an absolute source for nullfs and unionfs" do
    expect_raises(ArgumentError, /absolute/) { FreeBSD::Mount::Spec.nullfs("data", "/jails/web/data") }
    expect_raises(ArgumentError, /absolute/) { FreeBSD::Mount::Spec.new(:unionfs, "/x", "rel") }
    FreeBSD::Mount::Spec.new(:linprocfs, "/p", "linprocfs").from.should eq("linprocfs")
  end

  it "has an untrusted preset with nosuid, noexec and nosymfollow" do
    spec = FreeBSD::Mount::Spec.nullfs("/data", "/jails/web/data").untrusted
    spec.flags.should eq(FreeBSD::Mount::Flags::NoSuid | FreeBSD::Mount::Flags::NoExec | FreeBSD::Mount::Flags::NoSymFollow)
  end
end
