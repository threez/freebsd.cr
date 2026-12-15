require "./spec_helper"

{% if flag?(:freebsd) %}
  describe FreeBSD::ZFS::NvList do
    it "converts every value type to NvValue" do
      nvl = FreeBSD::ZFS::NvList.new
      sub = FreeBSD::ZFS::NvList.new
      begin
        nvl["s"] = "x"
        nvl["u"] = 5_u64
        nvl["b"] = true
        nvl["i"] = -3_i64
        nvl["a"] = ["p", "q"]
        nvl.add_flag("f")
        sub["k"] = 1_u64
        nvl["n"] = sub
        nvl["na"] = [sub, sub]
        nvl.to_h.should eq({
          "s"  => "x",
          "u"  => 5_u64,
          "b"  => true,
          "i"  => -3_i64,
          "a"  => ["p", "q"],
          "f"  => true,
          "n"  => {"k" => 1_u64},
          "na" => [{"k" => 1_u64}, {"k" => 1_u64}],
        })
      ensure
        nvl.free
        sub.free
      end
    end
  end
{% end %}
