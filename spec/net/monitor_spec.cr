require "./spec_helper"

{% if flag?(:freebsd) %}
  describe FreeBSD::Net::Monitor do
    it "opens without privileges and times out when nothing changes" do
      monitor = FreeBSD::Net.monitor(:routes, :neighbors, :nexthops)
      begin
        monitor.receive(20.milliseconds).should be_nil
      ensure
        monitor.close
      end
      monitor.closed?.should be_true
      monitor.receive.should be_nil
    end

    it "rejects unknown topics" do
      expect_raises(FreeBSD::Net::InvalidError, /unknown topic/) { FreeBSD::Net.monitor(:links) }
    end

    it "lists the neighbor tables without privileges" do
      FreeBSD::Net.neighbors.each(&.address.should_not(be_empty))
    end
  end
{% end %}
