require "./spec_helper"

private alias AF = FreeBSD::Archive

private def filters_sample(compression : AF::Compression) : Bytes
  io = IO::Memory.new
  AF::Writer.open(io, AF::Format::Tar, compression: compression) { |tar| tar.add_file("f", "x" * 100_000) }
  io.to_slice.dup
end

describe "FreeBSD::Archive::Reader filters" do
  {% if flag?(:freebsd) %}
    it "undoes only the compressions it was given" do
      xz = filters_sample(AF::Compression::Xz)
      AF::Reader.open(IO::Memory.new(xz), filters: ["xz"]) { |reader| reader.next_entry.not_nil!.path.should eq("f") }
      expect_raises(AF::ReadError) do
        AF::Reader.open(IO::Memory.new(xz), filters: ["gzip"]) { |reader| reader.next_entry }
      end
      expect_raises(AF::ReadError) do
        AF::Reader.open(IO::Memory.new(xz), filters: [] of String) { |reader| reader.next_entry }
      end
    end

    it "rejects an unknown filter name" do
      expect_raises(ArgumentError) { AF::Reader.new(IO::Memory.new(Bytes.new(10)), filters: ["lzop"]) }
    end

    it "decompress honours the filters too" do
      gzip = filters_sample(AF::Compression::Gzip)
      AF::Reader.decompress(IO::Memory.new(gzip), filters: ["gzip"]) { |reader| reader.filter_names.first.should eq("gzip") }
      AF::Reader.decompress(IO::Memory.new(gzip), filters: ["xz"]) { |reader| reader.filter_names.should eq(["none"]) }
    end

    it "counts the bytes consumed after decompression, skipped data included" do
      tar = filters_sample(AF::Compression::Xz)
      AF::Reader.open(IO::Memory.new(tar)) do |reader|
        reader.next_entry
        reader.uncompressed_bytes.should be > 0
        reader.next_entry.should be_nil
        reader.uncompressed_bytes.should be >= 100_000
      end
    end
  {% else %}
    pending "requires FreeBSD (libarchive)"
  {% end %}
end
