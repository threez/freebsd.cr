require "../spec_helper"
require "../../src/freebsd/nvlist"

describe FreeBSD::NVList::PullParser do
  it_on_capsicum "optional readers return nil for absent keys" do
    builder = FreeBSD::NVList::Builder.new
    builder.string("x", "y")
    pull = FreeBSD::NVList::PullParser.new(builder.to_unsafe)

    pull.read_string?("x").should eq("y")
    pull.read_string?("nope").should be_nil
    pull.read_bool?("nope").should be_nil
    pull.read_number?("nope").should be_nil
    pull.read_binary?("nope").should be_nil
    pull.read_nvlist?("nope").should be_nil
  end

  it_on_capsicum "raises KeyError for missing required keys" do
    builder = FreeBSD::NVList::Builder.new
    pull = FreeBSD::NVList::PullParser.new(builder.to_unsafe)

    expect_raises(KeyError) { pull.read_string("missing") }
    expect_raises(KeyError) { pull.read_bool("missing") }
    expect_raises(KeyError) { pull.read_number("missing") }
    expect_raises(KeyError) { pull.read_binary("missing") }
    expect_raises(KeyError) { pull.read_nvlist("missing") }
  end
end

describe "FreeBSD::NVList::PullParser type safety" do
  it_on_capsicum "raises WrongTypeError instead of aborting on a type mismatch" do
    builder = FreeBSD::NVList::Builder.new
    builder.number("n", 1_u64)
    pull = FreeBSD::NVList::PullParser.new(builder.to_unsafe)
    expect_raises(FreeBSD::NVList::WrongTypeError, /not a string/) { pull.read_string("n") }
    expect_raises(FreeBSD::NVList::WrongTypeError) { pull.read_bool("n") }
    expect_raises(FreeBSD::NVList::WrongTypeError) { pull.read_binary("n") }
    expect_raises(FreeBSD::NVList::WrongTypeError) { pull.read_nvlist("n") }
    expect_raises(FreeBSD::NVList::WrongTypeError) { pull.read_string?("n") }
    pull.read_number("n").should eq(1_u64)
  end

  it_on_capsicum "treats an nvlist null as nil in the optional readers" do
    builder = FreeBSD::NVList::Builder.new
    builder.null("s")
    pull = FreeBSD::NVList::PullParser.new(builder.to_unsafe)
    pull.null?("s").should be_true
    pull.read_string?("s").should be_nil
    pull.read_number?("s").should be_nil
    expect_raises(FreeBSD::NVList::WrongTypeError) { pull.read_string("s") }
  end
end
