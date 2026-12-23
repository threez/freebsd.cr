require "../spec_helper"
require "compress/gzip"
require "../../src/freebsd/privsep"
require "../../src/freebsd/services/archive"

private alias PA = FreeBSD::Services::Archive
private alias PAA = FreeBSD::Archive

private def ap_server(filters : Array(String) = ["xz", "gzip", "none"], entries : Int32 = 1000, entry_bytes : UInt64 = 1_u64 << 20,
                      total_bytes : UInt64 = 8_u64 << 20, path_bytes : Int32 = 4096) : PA::Server
  PA::Server.new(filters: filters, max_entries: entries, max_entry_bytes: entry_bytes, max_total_bytes: total_bytes, max_path_bytes: path_bytes)
end

private def ap_client(server : PA::Server) : PA::Api::Client
  a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "archive", dispatcher: server).start
  PA::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "archive", local: "main").start)
end

private def ap_input(bytes : Bytes) : File
  file = File.tempfile("svc-archive-paths-in")
  file.write(bytes)
  file.flush
  file.rewind
  file.delete
  file
end

private def ap_output : File
  file = File.tempfile("svc-archive-paths-out")
  file.delete
  file
end

private def ap_tar(compression : PAA::Compression = PAA::Compression::None, &) : Bytes
  io = IO::Memory.new
  PAA::Writer.open(io, PAA::Format::Tar, compression: compression) { |tar| yield tar }
  io.to_slice.dup
end

# A hand-made ustar block: the writer cannot set owner names, and a client
# controls every byte of what it hands in.
private def ap_raw_tar(name : String, data : String, type : Char = '0', uname : String = "", gname : String = "", link : String = "") : Bytes
  header = Bytes.new(512, 0_u8)
  put = ->(offset : Int32, text : String) { text.to_slice.copy_to(header[offset, text.bytesize]) }
  put.call(0, name)
  put.call(100, "0000644\0")
  put.call(108, "0000000\0")
  put.call(116, "0000000\0")
  put.call(124, data.bytesize.to_s(8).rjust(11, '0') + "\0")
  put.call(136, "00000000000\0")
  put.call(148, "        ")
  header[156] = type.ord.to_u8
  put.call(157, link)
  put.call(257, "ustar\0" + "00")
  put.call(265, uname)
  put.call(297, gname)
  sum = header.sum(&.to_i32)
  put.call(148, sum.to_s(8).rjust(6, '0') + "\0 ")
  io = IO::Memory.new
  io.write(header)
  io.write(data.to_slice)
  io.write(Bytes.new((512 - data.bytesize % 512) % 512, 0_u8))
  io.write(Bytes.new(1024, 0_u8))
  io.to_slice.dup
end

describe "FreeBSD::Services::Archive paths" do
  {% if flag?(:freebsd) %}
    describe "list" do
      it "stops a page before it would not fit one frame, then continues" do
        entries = 220
        input = ap_input(ap_tar { |tar| entries.times { |i| tar.add_file("#{"d" * 2900}/f#{i}", "x") } })
        client = ap_client(ap_server(entries: 1000))
        first = client.list(input, 0_u32, 1000_u32)
        first.more?.should be_true
        first.entries.size.should be < entries
        first.entries.size.should be > 50
        seen = [] of String
        PA.each_entry(client, input, page: 1000_u32) { |entry| seen << entry.path }
        seen.size.should eq(entries)
        seen.uniq.size.should eq(entries)
        input.close
      end

      it "pages with a small page through each_entry" do
        input = ap_input(ap_tar { |tar| 7.times { |i| tar.add_file("f#{i}", "x") } })
        client = ap_client(ap_server)
        seen = [] of String
        PA.each_entry(client, input, page: 2_u32) { |entry| seen << entry.path }
        seen.should eq((0..6).map { |i| "f#{i}" })
        input.close
      end

      it "reports owner names and link targets, and refuses ones longer than the path limit" do
        tar = ap_raw_tar("with-owner", "data", uname: "alice", gname: "staff")
        input = ap_input(tar)
        listing = ap_client(ap_server).list(input, 0_u32, 10_u32)
        listing.entries.first.uname.should eq("alice")
        listing.entries.first.gname.should eq("staff")
        input.close

        link = ap_input(ap_raw_tar("lnk", "", type: '2', link: "target/elsewhere"))
        ap_client(ap_server).list(link, 0_u32, 10_u32).entries.first.symlink_target.should eq("target/elsewhere")
        link.close

        # an owner name or a link target over the limit is as bad as a long path
        {tar, ap_raw_tar("lnk", "", type: '2', link: "t" * 60)}.each do |bytes|
          input = ap_input(bytes)
          expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server(path_bytes: 4)).list(input, 0_u32, 10_u32) }.what.should eq("path")
          input.close
        end
        long = ap_input(ap_tar { |tar_writer| tar_writer.add_file("p" * 5000, "x") })
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server).list(long, 0_u32, 10_u32) }.what.should eq("path")
        long.rewind
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server(path_bytes: 4999)).list(long, 0_u32, 10_u32) }.what.should eq("path")
        long.rewind
        ap_client(ap_server(path_bytes: 5000)).list(long, 0_u32, 10_u32).entries.size.should eq(1)
        long.close
      end

      it "answers BadArchive for input that is not a file it can read" do
        client = ap_client(ap_server)
        dir = File.open("/", "r") # a directory descriptor
        expect_raises(PA::Api::BadArchive) { client.list(dir, 0_u32, 10_u32) }
        dir.close
        empty = ap_input(Bytes.empty)
        client.list(empty, 0_u32, 10_u32).entries.should be_empty
        empty.close
        trailing = ap_input(Bytes.new(1024, 0_u8))
        client.list(trailing, 0_u32, 10_u32).entries.should be_empty
        trailing.close
        # a header that claims more data than the file has
        truncated = ap_raw_tar("big", "x" * 100)
        cut = ap_input(truncated[0, 512 + 20])
        expect_raises(PA::Api::BadArchive) { client.list(cut, 0_u32, 10_u32) }
        cut.close
      end

      it "lists formats that carry no owner names (zip, cpio)" do
        [PAA::Format::Zip, PAA::Format::Cpio, PAA::Format::Ustar].each do |format|
          io = IO::Memory.new
          PAA::Writer.open(io, format) { |writer| writer.add_file("a.txt", "hello") }
          input = ap_input(io.to_slice.dup)
          client = ap_client(ap_server)
          client.list(input, 0_u32, 10_u32).entries.map(&.path).should eq(["a.txt"])
          input.rewind
          output = ap_output
          client.read_entry(input, "a.txt", output, UInt64::MAX).should eq(5)
          output.close
          input.close
        end
      end

      it "stops at exactly max_entries entries" do
        input = ap_input(ap_tar { |tar| 3.times { |i| tar.add_file("f#{i}", "x") } })
        ap_client(ap_server(entries: 3)).list(input, 0_u32, 10_u32).entries.size.should eq(3)
        input.rewind
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server(entries: 2)).list(input, 0_u32, 10_u32) }.what.should eq("entries")
        input.close
      end
    end

    describe "read_entry" do
      it "stops at max_entries and at the path limit, and finds an entry exactly at the limit" do
        input = ap_input(ap_tar { |tar| 5.times { |i| tar.add_file("f#{i}", "data#{i}") } })
        output = ap_output
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server(entries: 2)).read_entry(input, "f4", output, UInt64::MAX) }.what.should eq("entries")
        input.rewind
        ap_client(ap_server(entries: 5)).read_entry(input, "f4", output, UInt64::MAX).should eq(5)
        input.rewind
        ap_client(ap_server(entry_bytes: 5_u64)).read_entry(input, "f1", output, UInt64::MAX).should eq(5)
        input.rewind
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server(entry_bytes: 4_u64)).read_entry(input, "f1", output, UInt64::MAX) }
        input.rewind
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server(path_bytes: 1)).read_entry(input, "f1", output, UInt64::MAX) }.what.should eq("path")
        input.rewind
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server(path_bytes: 1)).read_entry(input, "ff", output, UInt64::MAX) }.what.should eq("path")
        output.close
        input.close
      end

      it "reports an output it cannot write, and a client limit that cuts inside a chunk" do
        input = ap_input(ap_tar { |tar| tar.add_file("f", "x" * 5000) })
        readonly = File.open("/dev/null", "r")
        expect_raises(PA::Api::OutputFailed) { ap_client(ap_server).read_entry(input, "f", readonly, UInt64::MAX) }
        readonly.close
        input.rewind
        output = ap_output
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server).read_entry(input, "f", output, 1000_u64) }.what.should eq("entry_bytes")
        output.close
        input.close

        # the stream is longer than the entry says it is: the cut happens in the copy
        input = ap_input(ap_tar { |tar| tar.add_file("f", "x" * 5000) })
        output = ap_output
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server).decompress(input, output, "none", 1000_u64) }.what.should eq("output")
        output.info.size.should eq(1000)
        output.close
        input.close
      end

      it "refuses an archive that is a directory descriptor and an entry whose name is NUL-ish" do
        client = ap_client(ap_server)
        output = ap_output
        dir = File.open("/", "r")
        expect_raises(PA::Api::BadArchive) { client.read_entry(dir, "x", output, UInt64::MAX) }
        dir.close
        input = ap_input(ap_tar { |tar| tar.add_file("f", "x") })
        expect_raises(PA::Api::NotFound) { client.read_entry(input, "f\0", output, UInt64::MAX) } rescue nil
        expect_raises(PA::Api::NotFound) { client.read_entry(input, "", output, UInt64::MAX) }
        output.close
        input.close
      end
    end

    describe "decompress" do
      it "refuses everything when the total limit is 0, and a stream that is not what was named" do
        input = ap_input("plain".to_slice)
        output = ap_output
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server(total_bytes: 0_u64)).decompress(input, output, "none", UInt64::MAX) }.what.should eq("total_bytes")
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server(total_bytes: 0_u64)).decompress(input, output, "xz", UInt64::MAX) }.what.should eq("total_bytes")
        expect_raises(PA::Api::BadArchive) { ap_client(ap_server).decompress(input, output, "xz", UInt64::MAX) }
        input.rewind
        expect_raises(PA::Api::BadArchive) { ap_client(ap_server).decompress(input, output, "gzip", UInt64::MAX) }
        input.rewind
        gz = IO::Memory.new
        Compress::Gzip::Writer.open(gz) { |writer| writer.write("zipped".to_slice) }
        zipped = ap_input(gz.to_slice)
        # "none" never undoes a compression: the gzip bytes come out as they are
        ap_client(ap_server).decompress(zipped, output, "none", UInt64::MAX).should eq(gz.size)
        output.info.size.should eq(gz.size)
        output.close
        zipped.close
        input.close
      end

      it "refuses an empty stream, and cuts a stream exactly at the limit" do
        output = ap_output
        empty = ap_input(Bytes.empty)
        expect_raises(PA::Api::BadArchive) { ap_client(ap_server).decompress(empty, output, "none", UInt64::MAX) }
        empty.close
        input = ap_input("0123456789".to_slice)
        ap_client(ap_server).decompress(input, output, "none", 10_u64).should eq(10)
        input.rewind
        expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server).decompress(input, output, "none", 9_u64) }.what.should eq("output")
        output.close
        input.close
      end

      it "cuts a long stream at a limit that falls on a chunk boundary" do
        output = ap_output
        input = ap_input(Bytes.new(300_000) { |i| (i % 251).to_u8 })
        [65_536_u64, 131_072_u64, 1_u64, 65_535_u64].each do |limit|
          input.rewind
          output.truncate(0)
          output.rewind
          expect_raises(PA::Api::LimitExceeded) { ap_client(ap_server).decompress(input, output, "none", limit) }.what.should eq("output")
          output.info.size.should eq(limit)
        end
        output.close
        input.close
      end

      it "reports an output it cannot write" do
        input = ap_input("some data".to_slice)
        readonly = File.open("/dev/null", "r")
        expect_raises(PA::Api::OutputFailed) { ap_client(ap_server).decompress(input, readonly, "none", UInt64::MAX) }
        readonly.close
        input.close
      end
    end
  {% end %}
end
