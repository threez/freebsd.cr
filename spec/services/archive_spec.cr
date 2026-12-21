require "../spec_helper"
require "compress/gzip"
require "../../src/freebsd/privsep"
require "../../src/freebsd/services/archive"

private alias SA = FreeBSD::Services::Archive
private alias SAA = FreeBSD::Archive

private KNOWN_FILTERS = ["xz", "zstd", "gzip", "bzip2"]

# A server with room for the test archives.
private def archive_server(filters : Array(String) = KNOWN_FILTERS, entries : Int32 = 1000,
                           entry_bytes : UInt64 = 1_u64 << 20, total_bytes : UInt64 = 8_u64 << 20) : SA::Server
  SA::Server.new(filters: filters, max_entries: entries, max_entry_bytes: entry_bytes, max_total_bytes: total_bytes)
end

# Client of *server* over an in-process edge pair.
private def archive_client(server : SA::Server) : SA::Api::Client
  a, b = UNIXSocket.pair(Socket::Type::SEQPACKET)
  FreeBSD::Privsep::Edge.new(b, peer: "main", local: "archive", dispatcher: server).start
  SA::Api::Client.new(FreeBSD::Privsep::Edge.new(a, peer: "archive", local: "main").start)
end

# A read-only descriptor of *bytes* (an unlinked temporary file).
private def archive_input(bytes : Bytes) : IO::FileDescriptor
  file = File.tempfile("svc-archive-in")
  file.write(bytes)
  file.flush
  file.rewind
  file.delete
  file
end

# A scratch descriptor to write into.
private def archive_output : File
  file = File.tempfile("svc-archive-out")
  file.delete
  file
end

private def archive_contents(file : File) : Bytes
  file.flush
  file.rewind
  io = IO::Memory.new
  IO.copy(file, io)
  io.to_slice.dup
end

private def archive_tar(compression : SAA::Compression = SAA::Compression::None, &) : Bytes
  io = IO::Memory.new
  SAA::Writer.open(io, SAA::Format::Tar, compression: compression) { |tar| yield tar }
  io.to_slice.dup
end

private def archive_sample(compression : SAA::Compression = SAA::Compression::Xz) : Bytes
  archive_tar(compression) do |tar|
    tar.add_directory("dir", mode: 0o750)
    tar.add_file("dir/a.txt", "alpha\n", mode: 0o640)
    tar.add_file("b.txt", "bravo bravo\n")
    tar.add_symlink("link", "b.txt")
  end
end

# A tar holding one file of *size* zero bytes, compressed (tiny on the wire).
private def archive_bomb(size : Int64) : Bytes
  archive_tar(SAA::Compression::Xz) do |tar|
    tar.add_file("zeros", size, IO::Memory.new(Bytes.new(size, 0_u8)))
  end
end

private def stream(compression : SAA::Compression, content : Bytes) : Bytes
  io = IO::Memory.new
  # A raw compressed stream: a tar of nothing is not it, so use the
  # compressor of the writer around one file and strip nothing: the
  # service takes the `.tar.xz` as a stream and returns the tar.
  SAA::Writer.open(io, SAA::Format::Tar, compression: compression) do |tar|
    tar.add_file("f", content)
  end
  io.to_slice.dup
end

describe "FreeBSD::Services::Archive" do
  {% if flag?(:freebsd) %}
    describe "list" do
      it "lists the entries of a compressed tar" do
        client = archive_client(archive_server)
        entries = [] of SA::EntryInfo
        input = archive_input(archive_sample)
        SA.each_entry(client, input) { |entry| entries << entry }
        entries.map(&.path.chomp('/')).sort.should eq(["b.txt", "dir", "dir/a.txt", "link"])
        by = entries.to_h { |e| {e.path.chomp('/'), e} }
        by["dir"].directory?.should be_true
        by["dir"].mode.should eq(0o750_u32)
        by["dir/a.txt"].file?.should be_true
        by["dir/a.txt"].size.should eq(6)
        by["dir/a.txt"].size?.should eq(6)
        by["dir/a.txt"].mode.should eq(0o640_u32)
        (Time.utc - by["b.txt"].mtime).should be < 1.minute
        by["link"].symlink?.should be_true
        by["link"].symlink_target.should eq("b.txt")
        input.close
      end

      it "pages through the entries" do
        client = archive_client(archive_server)
        input = archive_input(archive_tar { |tar| 5.times { |i| tar.add_file("f#{i}", "x") } })
        first = client.list(input, 0_u32, 2_u32)
        first.entries.map(&.path).should eq(["f0", "f1"])
        first.more?.should be_true
        input.rewind
        last = client.list(input, 4_u32, 2_u32)
        last.entries.map(&.path).should eq(["f4"])
        last.more?.should be_false
        input.rewind
        client.list(input, 9_u32, 2_u32).entries.should be_empty
        input.close
      end

      it "reads plain, gzip, bzip2 and zstd tars too" do
        client = archive_client(archive_server)
        {SAA::Compression::None, SAA::Compression::Gzip, SAA::Compression::Bzip2, SAA::Compression::Zstd}.each do |compression|
          input = archive_input(archive_sample(compression))
          client.list(input, 0_u32, 10_u32).entries.size.should eq(4)
          input.close
        end
      end

      it "refuses a page size of 0" do
        client = archive_client(archive_server)
        input = archive_input(archive_sample)
        expect_raises(SA::Api::LimitExceeded) { client.list(input, 0_u32, 0_u32) }.what.should eq("max_entries")
        input.close
      end

      it "does not undo a compression that is not allowed" do
        client = archive_client(archive_server(["gzip"]))
        input = archive_input(archive_sample(SAA::Compression::Xz))
        expect_raises(SA::Api::BadArchive) { client.list(input, 0_u32, 10_u32) }
        input.close
      end

      it "answers BadArchive for garbage and for a truncated archive" do
        client = archive_client(archive_server)
        garbage = archive_input(Bytes.new(4096) { |i| ((i * 7919) % 256).to_u8 })
        expect_raises(SA::Api::BadArchive) { client.list(garbage, 0, 10) }
        garbage.close
        sample = archive_sample
        truncated = archive_input(sample[0, sample.size // 2])
        expect_raises(SA::Api::BadArchive) { client.list(truncated, 0, 10) }
        truncated.close
      end

      it "stops at max_entries" do
        client = archive_client(archive_server(entries: 3))
        input = archive_input(archive_tar { |tar| 5.times { |i| tar.add_file("f#{i}", "x") } })
        expect_raises(SA::Api::LimitExceeded) { client.list(input, 0_u32, 10_u32) }.what.should eq("entries")
        input.close
      end

      it "refuses an archive whose entries inflate past max_total_bytes before inflating them" do
        client = archive_client(archive_server(total_bytes: 1_u64 << 20))
        bomb = archive_bomb(64_i64 << 20)
        bomb.size.should be < 200_000
        input = archive_input(bomb)
        error = expect_raises(SA::Api::LimitExceeded) { client.list(input, 0_u32, 10_u32) }
        error.what.should eq("total_bytes")
        input.close
      end
    end

    describe "read_entry" do
      it "writes the data of the entry to the output" do
        client = archive_client(archive_server)
        input = archive_input(archive_sample)
        output = archive_output
        client.read_entry(input, "dir/a.txt", output, UInt64::MAX).should eq(6)
        String.new(archive_contents(output)).should eq("alpha\n")
        output.close
        input.close
      end

      it "raises NotFound for a missing path, a directory and a symlink" do
        client = archive_client(archive_server)
        input = archive_input(archive_sample)
        output = archive_output
        {"nope", "dir/", "dir", "link"}.each do |path|
          input.rewind
          error = expect_raises(SA::Api::NotFound) { client.read_entry(input, path, output, UInt64::MAX) }
          error.path.should eq(path)
        end
        archive_contents(output).should be_empty
        output.close
        input.close
      end

      it "honours the smaller of the client's and the handler's size limit" do
        small = archive_client(archive_server(entry_bytes: 4_u64))
        input = archive_input(archive_sample)
        output = archive_output
        expect_raises(SA::Api::LimitExceeded) { small.read_entry(input, "b.txt", output, UInt64::MAX) }.what.should eq("entry_bytes")
        input.rewind
        roomy = archive_client(archive_server)
        expect_raises(SA::Api::LimitExceeded) { roomy.read_entry(input, "b.txt", output, 3_u64) }.what.should eq("entry_bytes")
        archive_contents(output).should be_empty
        output.close
        input.close
      end

      it "stops inflating a bomb at the total limit" do
        client = archive_client(archive_server(entry_bytes: 1_u64 << 30, total_bytes: 1_u64 << 20))
        input = archive_input(archive_bomb(64_i64 << 20))
        output = archive_output
        error = expect_raises(SA::Api::LimitExceeded) { client.read_entry(input, "zeros", output, UInt64::MAX) }
        error.what.should eq("total_bytes")
        output.info.size.should eq(0)
        output.close
        input.close
      end

      it "refuses a path that is too long" do
        client = archive_client(archive_server)
        input = archive_input(archive_sample)
        output = archive_output
        expect_raises(SA::Api::LimitExceeded) { client.read_entry(input, "a" * 5000, output, UInt64::MAX) }.what.should eq("path")
        output.close
        input.close
      end
    end

    describe "decompress" do
      {% for name in %w[xz zstd gzip bzip2] %}
        it "decompresses {{ name.id }}" do
          client = archive_client(archive_server)
          content = Bytes.new(300_000) { |i| ((i * 13) % 241).to_u8 }
          compression = SAA::Compression.parse({{ name }})
          compressed = archive_input(stream(compression, content))
          output = archive_output
          written = client.decompress(compressed, output, {{ name }}, UInt64::MAX)
          result = archive_contents(output)
          written.should eq(result.size)
          # The stream is the tar the writer made: the file is inside it.
          result.size.should be > 300_000
          output.close
          compressed.close
        end
      {% end %}

      it "writes at most max_bytes and says so" do
        client = archive_client(archive_server)
        input = archive_input(archive_bomb(1_i64 << 20))
        output = archive_output
        error = expect_raises(SA::Api::LimitExceeded) { client.decompress(input, output, "xz", 100_000_u64) }
        error.what.should eq("output")
        output.info.size.should eq(100_000)
        output.close
        input.close
      end

      it "caps the output at the handler's total limit whatever the client asks" do
        client = archive_client(archive_server(total_bytes: 50_000_u64))
        input = archive_input(archive_bomb(1_i64 << 20))
        output = archive_output
        expect_raises(SA::Api::LimitExceeded) { client.decompress(input, output, "xz", UInt64::MAX) }
        output.info.size.should eq(50_000)
        output.close
        input.close
      end

      it "denies a compression that is not on the allow-list, and touches nothing" do
        client = archive_client(archive_server(["xz"]))
        input = archive_input(stream(SAA::Compression::Gzip, "x".to_slice))
        output = archive_output
        expect_raises(SA::Api::FilterDenied) { client.decompress(input, output, "gzip", UInt64::MAX) }.filter.should eq("gzip")
        expect_raises(SA::Api::FilterDenied) { client.decompress(input, output, "none", UInt64::MAX) }
        expect_raises(SA::Api::FilterDenied) { client.decompress(input, output, "lzop", UInt64::MAX) }
        archive_contents(output).should be_empty
        output.close
        input.close
      end

      it "refuses input that is not in the compression it was said to be" do
        client = archive_client(archive_server)
        input = archive_input(stream(SAA::Compression::Gzip, "hello".to_slice))
        output = archive_output
        expect_raises(SA::Api::BadArchive) { client.decompress(input, output, "xz", UInt64::MAX) }
        archive_contents(output).should be_empty
        output.close
        input.close
      end

      it "copies an uncompressed stream only when none is allowed" do
        client = archive_client(archive_server(["none"]))
        input = archive_input("plain text".to_slice)
        output = archive_output
        client.decompress(input, output, "none", UInt64::MAX).should eq(10)
        String.new(archive_contents(output)).should eq("plain text")
        output.close
        input.close
      end

      it "does not undo a stream inside a stream" do
        client = archive_client(archive_server)
        gzip = ->(bytes : Bytes) do
          io = IO::Memory.new
          Compress::Gzip::Writer.open(io) { |writer| writer.write(bytes) }
          io.to_slice.dup
        end
        input = archive_input(gzip.call(gzip.call("x".to_slice)))
        output = archive_output
        expect_raises(SA::Api::BadArchive) { client.decompress(input, output, "gzip", UInt64::MAX) }
        archive_contents(output).should be_empty
        input.rewind
        client.decompress(archive_input(gzip.call("x".to_slice)), output, "gzip", UInt64::MAX).should eq(1)
        output.close
        input.close
      end
    end

    describe "default configuration" do
      it "allows nothing" do
        client = archive_client(SA::Server.new)
        input = archive_input(archive_sample(SAA::Compression::None))
        output = archive_output
        expect_raises(SA::Api::LimitExceeded) { client.list(input, 0_u32, 10_u32) }.what.should eq("entries")
        input.rewind
        expect_raises(SA::Api::LimitExceeded) { client.read_entry(input, "b.txt", output, UInt64::MAX) }
        input.rewind
        {"xz", "zstd", "gzip", "bzip2", "none", ""}.each do |filter|
          expect_raises(SA::Api::FilterDenied) { client.decompress(input, output, filter, UInt64::MAX) }
        end
        archive_contents(output).should be_empty
        output.close
        input.close
      end

      it "rejects an unknown filter name in the configuration" do
        expect_raises(ArgumentError) { SA::Server.new(filters: ["lzop"]) }
      end
    end

    describe "in Capsicum capability mode" do
      it_on_capsicum "lists, reads and decompresses with only the given descriptors" do
        in_sandbox_child do
          client = archive_client(archive_server)
          archives = {
            xz:   archive_input(archive_sample(SAA::Compression::Xz)),
            zstd: archive_input(archive_sample(SAA::Compression::Zstd)),
            gzip: archive_input(archive_sample(SAA::Compression::Gzip)),
            bz2:  archive_input(archive_sample(SAA::Compression::Bzip2)),
          }
          stream_in = archive_input(stream(SAA::Compression::Xz, "streamed".to_slice))
          output = archive_output
          stream_out = archive_output

          FreeBSD::Capsicum.sandbox!
          FreeBSD::Capsicum.sandboxed?.should be_true
          # The way to files is closed ...
          expect_raises(File::Error) { File.open("/etc/passwd") }

          # ... and libarchive needs nothing else: all four decompressors
          # (built into libarchive, no helper program) and the tar parser
          # work on the descriptors.
          archives.each_value do |input|
            client.list(input, 0_u32, 10_u32).entries.size.should eq(4)
            input.rewind
            client.read_entry(input, "b.txt", output, UInt64::MAX).should eq(12)
          end
          String.new(archive_contents(output)).should eq("bravo bravo\n" * 4)
          written = client.decompress(stream_in, stream_out, "xz", UInt64::MAX)
          written.should be > 8
        end
      end
    end
  {% else %}
    pending "requires FreeBSD (libarchive)"
  {% end %}
end
