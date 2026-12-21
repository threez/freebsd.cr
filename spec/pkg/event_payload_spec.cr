require "../spec_helper"

private alias Ev = FreeBSD::Pkg::Event
private alias Off = FreeBSD::Pkg::Event::Offsets

{% if flag?(:freebsd) %}
  # A hand-made `struct pkg_event` (type + payload union) in memory.
  private class FakeEvent
    getter buffer : Pointer(UInt8)
    getter strings = [] of Bytes

    def initialize(kind : Ev::Kind)
      @buffer = Pointer(UInt8).malloc(256, 0_u8)
      @buffer.as(Int32*).value = kind.value
    end

    def int32(offset : Int, value : Int32) : self
      (@buffer + Off::PAYLOAD + offset).as(Int32*).value = value
      self
    end

    def int64(offset : Int, value : Int64) : self
      (@buffer + Off::PAYLOAD + offset).as(Int64*).value = value
      self
    end

    def string(offset : Int, value : String) : self
      bytes = "#{value}\0".to_slice.dup
      @strings << bytes
      (@buffer + Off::PAYLOAD + offset).as(Pointer(UInt8)*).value = bytes.to_unsafe
      self
    end

    def event : Ev
      Ev.new(@buffer.as(LibPkg::PkgEvent*))
    end
  end

  describe FreeBSD::Pkg::Event do
    it "reads each payload at the offset of its kind" do
      FakeEvent.new(Ev::Kind::Errno).string(Off::ERRNO_FUNC, "open").string(Off::ERRNO_ARG, "/x")
        .int32(Off::ERRNO_NO, 13).event.tap do |event|
        event.error_func.should eq("open")
        event.error_arg.should eq("/x")
        event.error_no.should eq(13)
      end
      FakeEvent.new(Ev::Kind::UpdateAdd).int32(Off::UPDATE_TOTAL, 9).int32(Off::UPDATE_DONE, 4).event.tap do |event|
        event.update_total.should eq(9)
        event.update_done.should eq(4)
      end
      FakeEvent.new(Ev::Kind::Debug).int32(Off::DEBUG_LEVEL, 3).string(Off::DEBUG_MSG, "dbg").event.tap do |event|
        event.debug_level.should eq(3)
        event.message.should eq("dbg")
      end
      FakeEvent.new(Ev::Kind::ProgressTick).int64(Off::PROGRESS_CURRENT, 5_i64).int64(Off::PROGRESS_TOTAL, 50_i64).event.tap do |event|
        event.progress_current.should eq(5)
        event.progress_total.should eq(50)
      end
      FakeEvent.new(Ev::Kind::Notice).string(0, "hello").event.message.should eq("hello")
      FakeEvent.new(Ev::Kind::Fetching).string(0, "https://x/y").event.url.should eq("https://x/y")
    end

    it "returns nil from accessors that do not belong to the kind (no wild pointer read)" do
      # A ProgressTick payload holds two integers; read as strings or
      # packages they would be wild pointers.
      tick = FakeEvent.new(Ev::Kind::ProgressTick).int64(0, 0x4141414141414141_i64).int64(8, 0x4242424242424242_i64).event
      tick.message.should be_nil
      tick.url.should be_nil
      tick.package.should be_nil
      tick.old_package.should be_nil
      tick.new_package.should be_nil
      tick.error_func.should be_nil
      tick.error_arg.should be_nil
      tick.error_no.should be_nil
      tick.repo_name.should be_nil
      tick.pkg_name.should be_nil
      tick.trigger_name.should be_nil
      tick.update_done.should be_nil
      tick.conflicting.should be_nil
      # And the other way round.
      notice = FakeEvent.new(Ev::Kind::Notice).string(0, "n").event
      notice.progress_current.should be_nil
      notice.package.should be_nil
      notice.debug_level.should be_nil
    end

    it "keeps the event count of the C header" do
      FreeBSD::Pkg::Event::Kind::PkgFetchBegin.value.should eq(15)
      FreeBSD::Pkg::Event::Kind::UpdateAdd.value.should eq(16)
      FreeBSD::Pkg::Event::Kind::ProgressTick.value.should eq(31)
      FreeBSD::Pkg::Event::Kind::Error.value.should eq(36)
    end
  end

  describe FreeBSD::Pkg::EventCallbacks do
    it "keeps an exception from the callback away from libpkg and re-raises it afterwards" do
      calls = 0
      FreeBSD::Pkg::EventCallbacks.register do |_event|
        calls += 1
        raise "boom from the callback"
      end
      event = FakeEvent.new(Ev::Kind::Notice).string(0, "x").event
      # What libpkg sees: a plain return value, never an exception.
      FreeBSD::Pkg::EventCallbacks.dispatch(event).should eq(1)
      # Later events are not passed on.
      FreeBSD::Pkg::EventCallbacks.dispatch(event).should eq(1)
      calls.should eq(1)
      expect_raises(Exception, "boom from the callback") { FreeBSD::Pkg::EventCallbacks.raise_pending! }
      FreeBSD::Pkg::EventCallbacks.raise_pending!
      FreeBSD::Pkg::EventCallbacks.dispatch(event).should eq(1)
      calls.should eq(2)
      FreeBSD::Pkg::EventCallbacks.raise_pending! rescue nil
    end
  end
{% end %}
