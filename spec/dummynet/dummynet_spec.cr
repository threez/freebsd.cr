require "./spec_helper"

private alias DN = FreeBSD::Dummynet

describe FreeBSD::Dummynet do
  it "builds flow masks like dnctl's mask option" do
    DN::Mask.new.empty?.should be_true
    mask = DN::Mask.new(dst_ip: 0xffffff00, dst_port: 0xffff, proto: 0xff)
    mask.empty?.should be_false
    mask.to_s.should eq("mask dst-ip 0xffffff00 dst-port 0xffff proto 0xff")
    DN::Mask.new(src_ip6: 64, queue: true).to_s.should eq("mask queue src-ip6 /64")
    DN::Mask.all.src_ip6.should eq(128)
    DN::Mask.all.flow_id.should eq(0xfffff)
    expect_raises(DN::InvalidError, /src_ip6 must be 0..128/) { DN::Mask.new(src_ip6: 129) }
    expect_raises(DN::InvalidError, /dst_port must be 0..65535/) { DN::Mask.new(dst_port: 70000) }
  end

  it "encodes AQM and scheduler parameters like dnctl" do
    DN::Codel.new.to_par.to_a.should eq([-1_i64, -1_i64, 0_i64] + [-1_i64] * 7)
    codel = DN::Codel.new(target: 10.milliseconds, interval: 200.milliseconds, ecn: true)
    codel.to_par.to_a.first(3).should eq([10_000_i64, 200_000_i64, 1_i64])
    DN::Codel.from_par(codel.to_par).should eq(codel)

    # dnctl's defaults: pie capdrop + dre + derand, fq_pie capdrop + derand + ecn.
    DN::Pie.new.to_par[6].should eq(2 | 8 | 16)
    DN::FqPie.new.to_par[6].should eq(1 | 2 | 16)
    DN::FqCodel.new.to_par[2].should eq(1)
    pie = DN::Pie.new(target: 20.milliseconds, tupdate: 30.milliseconds, max_burst: 100.milliseconds,
      max_ecn_threshold: 0.25, alpha: 0.5, beta: 2.0, ecn: true, on_off: true)
    par = pie.to_par
    par[3].should eq(2048)
    par[4].should eq(4096)
    DN::Pie.from_par(par).should eq(pie)
    fq = DN::FqCodel.new(target: 5.milliseconds, interval: 100.milliseconds, quantum: 1514, limit: 10240, flows: 1024)
    DN::FqCodel.from_par(fq.to_par).should eq(fq)
    fq_pie = DN::FqPie.new(target: 15.milliseconds, tupdate: 15.milliseconds, max_burst: 150.milliseconds,
      max_ecn_threshold: 0.125, alpha: 0.125, beta: 1.25, quantum: 1514, limit: 10240, flows: 1024)
    DN::FqPie.from_par(fq_pie.to_par).should eq(fq_pie)
  end

  it "rejects bad arguments before asking the kernel" do
    expect_raises(DN::InvalidError, /numbers are 1..65535/) { DN.configure_pipe(0) }
    expect_raises(DN::InvalidError, /numbers are 1..65535/) { DN.configure_queue(70000, scheduler: 1) }
    expect_raises(DN::InvalidError, /delay must be/) { DN.configure_pipe(1, delay: 11.seconds) }
    expect_raises(DN::InvalidError, /bandwidth must be/) { DN.configure_pipe(1, bandwidth: -1) }
    expect_raises(DN::InvalidError, /packet_loss must be 0..1/) { DN.configure_pipe(1, packet_loss: 1.5) }
    expect_raises(DN::InvalidError, /queue_size or queue_bytes/) { DN.configure_pipe(1, queue_size: 10, queue_bytes: 10000) }
    expect_raises(DN::InvalidError, /red or aqm, not both/) do
      DN.configure_pipe(1, red: DN::Red.new(0.002, 5, 15, 0.1), aqm: DN::Codel.new)
    end
    expect_raises(DN::InvalidError, /ecn needs red or aqm/) { DN.configure_pipe(1, ecn: true) }
    expect_raises(DN::InvalidError, /min_threshold < max_threshold/) { DN.configure_pipe(1, red: DN::Red.new(0.002, 15, 5, 0.1)) }
    expect_raises(DN::InvalidError, /weight must be 1..100/) { DN.configure_queue(1, scheduler: 1, weight: 0) }
    expect_raises(DN::InvalidError, /unknown scheduler type :cbq/) { DN.configure_scheduler(1, type: :cbq) }
    expect_raises(DN::InvalidError, /need type FQ_CODEL, not QFQ/) { DN.configure_scheduler(1, type: :qfq, params: DN::FqCodel.new) }
    DN.pipe?(0).should be_nil if DN::SUPPORTED
  end

  it "needs root to configure dummynet" do
    {% if flag?(:freebsd) %}
      pending!("running as root") if DUMMYNET_ROOT
      DN.available?.should be_a(Bool)
      expect_raises(DN::PermissionError) { DN.configure_pipe(1, bandwidth: 1_000_000) }
      expect_raises(DN::PermissionError) { DN.pipes }
    {% else %}
      DN.available?.should be_false
      expect_raises(DN::UnsupportedPlatformError) { DN.pipes }
    {% end %}
  end
end
