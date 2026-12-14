require "./spec_helper"

private alias S = FreeBSD::Sysctl

# Root-only (CI): writes harmless OIDs and puts them back.
describe "FreeBSD::Sysctl (root)" do
  it "writes and restores an integer OID" do
    pending!("requires root") unless SYSCTL_ROOT
    old = S.get_u64("kern.ipc.somaxconn")
    begin
      S.set("kern.ipc.somaxconn", old + 1)
      S.get_u64("kern.ipc.somaxconn").should eq(old + 1)
      sysctl_cmd("-n", "kern.ipc.somaxconn").strip.should eq((old + 1).to_s)
    ensure
      S.set("kern.ipc.somaxconn", old)
    end
    S.get_u64("kern.ipc.somaxconn").should eq(old)
  end

  it "writes and restores a string OID" do
    pending!("requires root") unless SYSCTL_ROOT
    old = S.get_string("kern.domainname")
    begin
      S.set("kern.domainname", "crystal.test")
      S.get_string("kern.domainname").should eq("crystal.test")
      sysctl_cmd("-n", "kern.domainname").strip.should eq("crystal.test")
    ensure
      S.set("kern.domainname", old)
    end
    S.get_string("kern.domainname").should eq(old)
  end

  it "writes booleans and refuses what the kernel refuses" do
    pending!("requires root") unless SYSCTL_ROOT
    old = S.get_i64("net.inet.ip.forwarding")
    begin
      S.set("net.inet.ip.forwarding", true)
      S.get_i64("net.inet.ip.forwarding").should eq(1)
      S.set("net.inet.ip.forwarding", false)
      S.get_i64("net.inet.ip.forwarding").should eq(0)
    ensure
      S.set("net.inet.ip.forwarding", old)
    end
    expect_raises(S::InvalidError, /read-only/) { S.set("kern.ostype", "Linux") }
    if tunable = S.list("kern").find(&.boot_only?)
      expect_raises(S::InvalidError, /boot-time tunable/) { S.set(tunable.name, 1) }
    end
  end
end
