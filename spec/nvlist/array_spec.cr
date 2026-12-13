require "../spec_helper"
require "../../src/freebsd/nvlist"

describe "FreeBSD::NVList arrays and iteration" do
  it "round-trips number and string arrays" do
    builder = FreeBSD::NVList::Builder.new
    builder.number_array("n", [1, 2, 3])
    builder.string_array("s", ["a", "bc"])
    pull = FreeBSD::NVList::PullParser.new(builder.to_unsafe)
    pull.read_number_array("n").should eq([1_u64, 2_u64, 3_u64])
    pull.read_string_array("s").should eq(["a", "bc"])
    pull.read_number_array?("missing").should be_nil
    expect_raises(FreeBSD::NVList::WrongTypeError) { pull.read_number_array("s") }
    expect_raises(KeyError) { pull.read_string_array("missing") }
  ensure
    builder.try(&.close)
  end

  it "builds arrays of nested nvlists" do
    builder = FreeBSD::NVList::Builder.new
    builder.nvlist_array("items", [{"a", 1}, {"b", 2}]) do |child, (name, id)|
      child.string("name", name)
      child.number("id", id.to_u64)
      child.nvlist_array("tags", [name]) { |tag, value| tag.string("v", value) }
    end
    items = FreeBSD::NVList::PullParser.new(builder.to_unsafe).read_nvlist_array("items")
    items.map(&.read_string("name")).should eq(["a", "b"])
    items.map(&.read_number("id")).should eq([1_u64, 2_u64])
    items[1].read_nvlist_array("tags").first.read_string("v").should eq("b")
    expect_raises(ArgumentError, /empty/) { builder.nvlist_array("none", [] of Int32) { } }
  ensure
    builder.try(&.close)
  end

  it "refuses empty arrays, which libnv cannot hold" do
    builder = FreeBSD::NVList::Builder.new
    expect_raises(ArgumentError, /empty/) { builder.number_array("n", [] of UInt64) }
    expect_raises(ArgumentError, /empty/) { builder.string_array("s", [] of String) }
  ensure
    builder.try(&.close)
  end

  it "lists keys in order and decodes everything with #to_h" do
    builder = FreeBSD::NVList::Builder.new
    builder.number("a", 1_u64)
    builder.string("b", "x")
    builder.bool("c", true)
    builder.null("d")
    builder.binary("e", Bytes[1, 2])
    builder.number_array("f", [7])
    builder.nvlist("g", &.string_array("h", ["y"]))
    pull = FreeBSD::NVList::PullParser.new(builder.to_unsafe)
    pull.keys.should eq(%w[a b c d e f g])
    hash = pull.to_h
    hash["a"].should eq(1_u64)
    hash["b"].should eq("x")
    hash["c"].should be_true
    hash["d"].should be_nil
    hash["e"].should eq(Bytes[1, 2])
    hash["f"].should eq([7_u64])
    hash["g"].should eq({"h" => ["y"]})
  ensure
    builder.try(&.close)
  end
end
