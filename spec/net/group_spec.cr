require "./spec_helper"

# Reading groups works for everyone; adding and removing is in group_root_spec.
{% if flag?(:freebsd) %}
  describe "FreeBSD::Net interface groups (read)" do
    it "lists the groups of an interface and the members of a group" do
      loopback = FreeBSD::Net.interfaces.find { |iface| iface.name.starts_with?("lo") } || fail "no loopback"
      groups = loopback.groups
      groups.should contain("all")
      groups.should contain("lo")
      loopback.in_group?("all").should be_true
      loopback.in_group?("nonexistent").should be_false

      FreeBSD::Net.group_members("all").should contain(loopback.name)
      FreeBSD::Net.group_members("lo").should contain(loopback.name)
      FreeBSD::Net.group_interfaces("lo").map(&.name).should contain(loopback.name)
      FreeBSD::Net.groups.should contain("all")
      FreeBSD::Net.group?("all").should be_true
    end

    it "reports unknown groups" do
      FreeBSD::Net.group?("nosuchgroup").should be_false
      expect_raises(FreeBSD::Net::NotFoundError) { FreeBSD::Net.group_members("nosuchgroup") }
    end

    it "matches ifconfig -g" do
      pending!("no ifconfig") unless File::Info.executable?("/sbin/ifconfig")
      expected = netcmd("ifconfig", "-g", "all").split
      FreeBSD::Net.group_members("all").sort.should eq(expected.sort)
    end

    it "refuses bad group names without asking the kernel" do
      iface = FreeBSD::Net.interfaces.first
      expect_raises(FreeBSD::Net::InvalidError, /digit/) { iface.add_group("dmz2") }
      expect_raises(FreeBSD::Net::InvalidError, /digit/) { iface.remove_group("dmz2") }
    end
  end
{% end %}
