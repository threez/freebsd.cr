require "./spec_helper"

private def rec(wd : Int32, mask : UInt32, cookie : UInt32, name : String?, pad_to : Int32 = 0) : Bytes
  io = IO::Memory.new
  data = name ? name.to_slice : Bytes.empty
  len = data.empty? ? 0 : Math.max(data.size + 1, pad_to)
  len = ((len + 3) // 4) * 4 unless len == 0
  io.write_bytes(wd, IO::ByteFormat::SystemEndian)
  io.write_bytes(mask, IO::ByteFormat::SystemEndian)
  io.write_bytes(cookie, IO::ByteFormat::SystemEndian)
  io.write_bytes(len.to_u32, IO::ByteFormat::SystemEndian)
  io.write(data)
  (len - data.size).times { io.write_byte(0_u8) }
  io.to_slice.dup
end

# Decoding of inotify records: pure logic, runs on any platform.
describe FreeBSD::Inotify::Event do
  it "parses records with and without names" do
    bytes = rec(1, 0x100_u32, 0_u32, "new.txt") + rec(1, 0x4000_0000_u32 | 0x400_u32, 0_u32, nil)
    events = IN::Event.parse(bytes)
    events.size.should eq(2)
    events[0].wd.should eq(1)
    events[0].mask.should eq(IN::Mask::Create)
    events[0].name.should eq("new.txt")
    events[0].path.should be_nil
    events[1].name.should be_nil
    events[1].mask.should eq(IN::Mask::DeleteSelf | IN::Mask::IsDir)
    events[1].dir?.should be_true
  end

  it "keeps rename cookies and resolves watch paths" do
    bytes = rec(3, 0x40_u32, 77_u32, "a") + rec(3, 0x80_u32, 77_u32, "b", pad_to: 16)
    events = IN::Event.parse(bytes, {3 => "/srv/dir"})
    events.map(&.cookie).should eq([77_u32, 77_u32])
    events.map(&.mask).should eq([IN::Mask::MovedFrom, IN::Mask::MovedTo])
    events.map(&.path).should eq(["/srv/dir/a", "/srv/dir/b"])
    events[1].name.should eq("b")
    events[0].watch_path.should eq("/srv/dir")
  end

  it "reports the watched object itself by its path" do
    event = IN::Event.parse(rec(2, 0x8000_u32, 0_u32, nil), {2 => "/etc/rc.conf"}).first
    event.ignored?.should be_true
    event.path.should eq("/etc/rc.conf")
  end

  it "reports queue overflows" do
    event = IN::Event.parse(rec(-1, 0x4000_u32, 0_u32, nil)).first
    event.overflow?.should be_true
    event.wd.should eq(-1)
  end

  it "rejects truncated records" do
    bytes = rec(1, 0x100_u32, 0_u32, "name")
    expect_raises(ArgumentError) { IN::Event.parse(bytes[0, 10]) }
    expect_raises(ArgumentError) { IN::Event.parse(bytes[0, bytes.size - 2]) }
    IN::Event.parse(Bytes.empty).should be_empty
  end

  it "separates events from watch flags in a mask" do
    mask = IN::Mask::Create | IN::Mask::Delete | IN::Mask::OnlyDir | IN::Mask::OneShot
    mask.events.should eq(IN::Mask::Create | IN::Mask::Delete)
    IN::Mask::Close.should eq(IN::Mask::CloseWrite | IN::Mask::CloseNowrite)
    IN::Mask::Move.should eq(IN::Mask::MovedFrom | IN::Mask::MovedTo)
    IN::Mask::AllEvents.value.should eq(0xfff)
  end
end
