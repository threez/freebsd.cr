require "./spec_helper"

private alias DN = FreeBSD::Dummynet

private def require_dummynet : Nil
  pending!("requires root") unless DUMMYNET_ROOT
  pending!("dummynet.ko did not load") unless DN.available?
end

describe "FreeBSD::Dummynet (root)" do
  it "configures a pipe and reads it back like dnctl" do
    require_dummynet
    number = DN_TEST_BASE + 1
    begin
      pipe = DN.configure_pipe(number, bandwidth: 1_000_000, delay: 30.milliseconds, burst: 4096, queue_size: 20,
        packet_loss: 0.05, mask: DN::Mask.new(dst_ip: 0xffffffff), buckets: 64, no_error: true)
      pipe.number.should eq(number)
      pipe.bandwidth.should eq(1_000_000)
      pipe.delay.should eq(30.milliseconds)
      pipe.burst.should eq(4096)
      pipe.queue_size.should eq(DN::QueueSize.new(20, false))
      pipe.packet_loss.should be_close(0.05, 0.000001)
      pipe.mask.should eq(DN::Mask.new(dst_ip: 0xffffffff))
      pipe.buckets.should eq(64)
      pipe.no_error?.should be_true
      pipe.red.should be_nil
      pipe.aqm.should be_nil
      pipe.flows.should be_empty
      DN.pipes.map(&.number).should contain(number)

      shown = dnctl("pipe", number.to_s, "show")
      shown.should contain("#{number}:   1.000 Mbit/s   30 ms")
      shown.should contain(" 20 sl.plr 0.050000")
      shown.should contain("-> 0xffffffff/0x0000")

      # Configuring again replaces the settings.
      DN.configure_pipe(number, bandwidth: 2_000_000, queue_bytes: 65536)
      replaced = DN.pipe(number)
      replaced.bandwidth.should eq(2_000_000)
      replaced.delay.should eq(Time::Span.zero)
      replaced.queue_size.should eq(DN::QueueSize.new(65536, true))
      replaced.packet_loss.should eq(0.0)

      DN.delete_pipe(number)
      DN.pipe?(number).should be_nil
      expect_raises(DN::NotFoundError) { DN.delete_pipe(number) }
      expect_raises(DN::NotFoundError) { DN.pipe(number) }
    ensure
      DN.delete_pipe(number) rescue nil
    end
  end

  it "configures RED and CoDel and reads their parameters back" do
    require_dummynet
    pipe_number = DN_TEST_BASE + 2
    queue_number = DN_TEST_BASE + 3
    begin
      red = DN::Red.new(0.002, 5, 15, 0.1, gentle: true)
      pipe = DN.configure_pipe(pipe_number, bandwidth: 10_000_000, queue_size: 50, red: red, ecn: true)
      read = pipe.red || fail "no RED read back"
      read.weight.should be_close(0.002, 0.0001)
      read.min_threshold.should eq(5)
      read.max_threshold.should eq(15)
      read.max_probability.should be_close(0.1, 0.0001)
      read.gentle.should be_true
      pipe.ecn?.should be_true
      dnctl("pipe", pipe_number.to_s, "show").should contain("GRED w_q 0.001999 min_th 5 max_th 15 max_p 0.099991 (ecn)")

      codel = DN::Codel.new(target: 10.milliseconds, interval: 200.milliseconds, ecn: true)
      mask = DN::Mask.new(src_ip6: 64, proto: 0xff)
      queue = DN.configure_queue(queue_number, scheduler: pipe_number, weight: 30, queue_bytes: 65536,
        aqm: codel, mask: mask)
      queue.number.should eq(queue_number)
      queue.scheduler.should eq(pipe_number)
      queue.weight.should eq(30)
      queue.queue_size.should eq(DN::QueueSize.new(65536, true))
      queue.aqm.should eq(codel)
      queue.mask.should eq(mask)
      DN.queues.map(&.number).should contain(queue_number)
      shown = dnctl("queue", queue_number.to_s, "show")
      shown.should contain("q#{queue_number}")
      shown.should contain("weight 30")
      shown.should contain("CoDel")

      # Pipe N's scheduler is number N (WF2Q+), with the queue attached.
      sched = DN.scheduler(pipe_number)
      sched.type.should eq("WF2Q+")
      sched.queues.should eq([queue_number])
      sched.bandwidth.should eq(10_000_000)

      DN.delete_queue(queue_number)
      DN.queue?(queue_number).should be_nil
    ensure
      DN.delete_queue(queue_number) rescue nil
      DN.delete_pipe(pipe_number) rescue nil
    end
  end

  it "configures schedulers with their parameters and queues" do
    require_dummynet
    fq_number = DN_TEST_BASE + 4
    qfq_number = DN_TEST_BASE + 5
    queue_number = DN_TEST_BASE + 6
    begin
      params = DN::FqCodel.new(target: 10.milliseconds, quantum: 1000, limit: 2000, flows: 512)
      sched = DN.configure_scheduler(fq_number, params: params, bandwidth: 50_000_000, delay: 20.milliseconds)
      sched.type.should eq("FQ_CODEL")
      sched.bandwidth.should eq(50_000_000)
      sched.delay.should eq(20.milliseconds)
      fq = sched.params.as(DN::FqCodel)
      fq.target.should eq(10.milliseconds)
      fq.interval.should eq(100.milliseconds)
      fq.ecn.should be_true
      fq.quantum.should eq(1000)
      fq.limit.should eq(2000)
      fq.flows.should eq(512)
      dnctl("sched", fq_number.to_s, "show").should contain("FQ_CODEL")

      qfq = DN.configure_scheduler(qfq_number, type: :qfq, mask: DN::Mask.all)
      qfq.type.should eq("QFQ")
      qfq.mask.should eq(DN::Mask.all)
      qfq.params.should be_nil
      DN.configure_queue(queue_number, scheduler: qfq_number, weight: 10, lmax: 1500)
      DN.scheduler(qfq_number).queues.should eq([queue_number])
      DN.queue(queue_number).lmax.should eq(1500)
      DN.schedulers.map(&.number).should contain(qfq_number)
      dnctl("sched", qfq_number.to_s, "show").should contain("type QFQ")

      expect_raises(DN::NotFoundError, /scheduler #{DN_TEST_BASE + 99} does not exist/) do
        DN.configure_queue(DN_TEST_BASE + 7, scheduler: DN_TEST_BASE + 99)
      end
      expect_raises(DN::InvalidError) { DN.configure_scheduler(DN_TEST_BASE + 8, type: "nosuch") }

      DN.delete_scheduler(qfq_number)
      DN.scheduler?(qfq_number).should be_nil
      expect_raises(DN::NotFoundError) { DN.delete_scheduler(qfq_number) }
    ensure
      DN.delete_queue(queue_number) rescue nil
      DN.delete_scheduler(fq_number) rescue nil
      DN.delete_scheduler(qfq_number) rescue nil
    end
  end

  it "flushes everything" do
    require_dummynet
    pending!("other dummynet objects exist; not flushing them") unless DN.pipes.empty? && DN.queues.empty? && DN.schedulers.empty?
    DN.configure_pipe(DN_TEST_BASE + 9, bandwidth: 1_000_000)
    DN.configure_queue(DN_TEST_BASE + 10, scheduler: DN_TEST_BASE + 9)
    DN.flush
    DN.pipes.should be_empty
    DN.queues.should be_empty
    DN.schedulers.should be_empty
  end
end
