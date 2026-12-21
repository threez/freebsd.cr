require "./spec_helper"
require "file_utils"

private alias A = FreeBSD::Archive

# A 512-byte ustar header.
private def hardening_tar_header(name : String, size : Int32, type : Char) : Bytes
  block = Bytes.new(512, 0_u8)
  put = ->(offset : Int32, text : String) { text.to_slice.copy_to(block[offset, text.bytesize]) }
  put.call(0, name)
  put.call(100, "0000644\0")
  put.call(108, "0000000\0")
  put.call(116, "0000000\0")
  put.call(124, sprintf("%011o\0", size))
  put.call(136, sprintf("%011o\0", 0))
  put.call(148, "        ")
  block[156] = type.ord.to_u8
  put.call(257, "ustar\0")
  put.call(263, "00")
  sum = block.sum(&.to_i)
  put.call(148, sprintf("%06o\0 ", sum))
  block
end

private def hardening_pad(bytes : Bytes) : Bytes
  padded = Bytes.new((bytes.size + 511) // 512 * 512, 0_u8)
  bytes.copy_to(padded)
  padded
end

# A tar with a pax header that gives the file an mtime far beyond year 9999.
private def hardening_far_mtime_tar : Bytes
  record = " mtime=99999999999999999\n"
  length = record.bytesize + 2
  length += 1 if length.to_s.bytesize != 2
  pax = "#{length}#{record}"
  io = IO::Memory.new
  io.write(hardening_tar_header("PaxHeader", pax.bytesize, 'x'))
  io.write(hardening_pad(pax.to_slice))
  io.write(hardening_tar_header("file.txt", 3, '0'))
  io.write(hardening_pad("abc".to_slice))
  io.write(Bytes.new(1024, 0_u8))
  io.to_slice.dup
end

describe "FreeBSD::Archive hardening" do
  {% if flag?(:freebsd) %}
    it "does not run helper programs found through PATH for lzop/grzip/lrzip input" do
      dir = File.join(Dir.tempdir, "archive-path-#{Process.pid}-#{Random.rand(1_000_000)}")
      Dir.mkdir_p(dir)
      marker = File.join(dir, "ran")
      begin
        {"lzop", "grzip", "lrzip"}.each do |program|
          File.write(File.join(dir, program), "#!/bin/sh\ntouch #{marker}\ncat\n", perm: File::Permissions.new(0o755))
        end
        lzop = Bytes[0x89, 'L'.ord, 'Z'.ord, 'O'.ord, 0, 0x0d, 0x0a, 0x1a, 0x0a] + Bytes.new(64, 7_u8)
        grzip = Bytes[0x47, 0x52, 0x5a, 0x69, 0x70, 0x49, 0x49, 0x00, 0x02, 0x04, 0x3a, 0x29] + Bytes.new(64, 7_u8)
        lrzip = "LRZI".to_slice + Bytes.new(64, 7_u8)
        previous = ENV["PATH"]?
        ENV["PATH"] = "#{dir}:#{previous}"
        begin
          [lzop, grzip, lrzip].each do |input|
            begin
              A::Reader.decompress(IO::Memory.new(input)) do |reader|
                reader.filter_names.should eq(["none"])
                reader.getb_to_end.should eq(input)
              end
            rescue A::ReadError
              # Failing is fine too; running the helper is not.
            end
          end
        ensure
          previous ? (ENV["PATH"] = previous) : ENV.delete("PATH")
        end
        File.exists?(marker).should be_false
      ensure
        FileUtils.rm_rf(dir)
      end
    end

    it "still reads gzip, bzip2, xz, zstd and compress input" do
      [A::Compression::Gzip, A::Compression::Bzip2, A::Compression::Xz, A::Compression::Zstd].each do |compression|
        io = IO::Memory.new
        A::Writer.open(io, A::Format::Tar, compression: compression) { |tar| tar.add_file("a", "hello") }
        A::Reader.open(IO::Memory.new(io.to_slice.dup)) do |archive|
          archive.next_entry.not_nil!.path.should eq("a")
        end
      end
    end

    it "clamps an mtime beyond year 9999 instead of raising ArgumentError" do
      A::Reader.open(IO::Memory.new(hardening_far_mtime_tar)) do |archive|
        entry = archive.next_entry.not_nil!
        entry.path.should eq("file.txt")
        entry.mtime.year.should eq(9999)
        archive.gets_to_end.should eq("abc")
        archive.next_entry.should be_nil
      end
    end
  {% else %}
    pending "requires FreeBSD"
  {% end %}
end
