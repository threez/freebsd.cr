require "./spec_helper"

private alias A = FreeBSD::Archive

private def sample_tar(compression : A::Compression) : Bytes
  io = IO::Memory.new
  A::Writer.open(io, A::Format::Tar, compression: compression) do |writer|
    writer.add_directory("dir", mode: 0o750)
    writer.add_file("dir/hello.txt", "hello world\n", mode: 0o600, mtime: Time.utc(2024, 1, 2, 3, 4, 5))
    writer.add_symlink("dir/link", "hello.txt")
    writer.add_file("big.bin", Bytes.new(300_000) { |i| (i % 251).to_u8 })
  end
  io.to_slice.dup
end

describe "FreeBSD::Archive" do
  {% if flag?(:freebsd) %}
    it "round-trips entries through every compression" do
      A::Compression.each do |compression|
        bytes = sample_tar(compression)
        entries = {} of String => A::Entry
        data = {} of String => Bytes
        A::Reader.open(IO::Memory.new(bytes)) do |archive|
          archive.each_entry do |entry|
            path = entry.path.chomp('/')
            entries[path] = entry
            data[path] = archive.gets_to_end.to_slice
          end
          archive.format_name.should contain("tar")
        end
        entries.keys.sort!.should eq(["big.bin", "dir", "dir/hello.txt", "dir/link"])
        hello = entries["dir/hello.txt"]
        hello.file?.should be_true
        hello.size.should eq(12)
        hello.mode.should eq(0o600)
        hello.mtime.should eq(Time.utc(2024, 1, 2, 3, 4, 5))
        String.new(data["dir/hello.txt"]).should eq("hello world\n")
        entries["dir/link"].symlink?.should be_true
        entries["dir/link"].symlink_target.should eq("hello.txt")
        entries["dir"].directory?.should be_true
        entries["dir"].mode.should eq(0o750)
        data["big.bin"].size.should eq(300_000)
        data["big.bin"][251].should eq(0)
        data["big.bin"][299_999].should eq((299_999 % 251).to_u8)
      end
    end

    it "reports the compression filter" do
      {% for pair in [["Xz", "xz"], ["Zstd", "zstd"], ["Gzip", "gzip"], ["Bzip2", "bzip2"]] %}
        A::Reader.open(IO::Memory.new(sample_tar(A::Compression::{{ pair[0].id }}))) do |archive|
          archive.next_entry
          archive.filter_names.should contain({{ pair[1] }})
        end
      {% end %}
    end

    it "skips unread data when moving to the next entry" do
      A::Reader.open(IO::Memory.new(sample_tar(A::Compression::Gzip))) do |archive|
        paths = [] of String
        archive.each_entry { |entry| paths << entry.path }
        paths.size.should eq(4)
        archive.next_entry.should be_nil
      end
    end

    it "decompresses a raw xz stream" do
      payload = Bytes.new(1_000_000) { |i| (i % 7).to_u8 }
      packed = IO::Memory.new
      # xz(1) is used here to produce the input only.
      status = Process.run("/usr/bin/xz", ["-c"], input: IO::Memory.new(payload), output: packed)
      status.success?.should be_true
      packed.rewind
      A::Reader.decompress(packed) do |reader|
        output = IO::Memory.new
        IO.copy(reader, output)
        output.to_slice.should eq(payload)
      end
    end

    it "passes plain data through the raw reader" do
      A::Reader.decompress(IO::Memory.new("plain text")) do |reader|
        reader.gets_to_end.should eq("plain text")
      end
    end

    it "requires the expected compression when asked" do
      expect_raises(A::ReadError, /not xz/) { A::Reader.decompress(IO::Memory.new("plain"), filter: "xz") { } }
    end

    it "raises ReadError on garbage" do
      expect_raises(A::ReadError) do
        A::Reader.open(IO::Memory.new("this is not an archive at all" * 100)) do |archive|
          archive.next_entry
        end
      end
    end

    it "propagates source IO errors as the cause" do
      error = expect_raises(A::ReadError, /boom/) do
        A::Reader.open(FailingIO.new) { |archive| archive.next_entry }
      end
      error.cause.should be_a(IO::Error)
    end

    it "rejects unknown writer options" do
      expect_raises(A::OptionError) do
        A::Writer.new(IO::Memory.new, A::Format::Iso9660, options: "iso9660:no-such-option=1")
      end
    end

    it "builds the iso9660 option string" do
      A::Writer.iso9660_options("cidata", true, false).should eq("iso9660:volume-id=cidata,iso9660:rockridge,iso9660:!joliet")
      A::Writer.iso9660_options(nil, false, true, "iso9660:iso-level=3").should eq("iso9660:!rockridge,iso9660:joliet,iso9660:iso-level=3")
      expect_raises(A::OptionError) { A::Writer.iso9660_options("x" * 33, true, false) }
    end

    describe "iso9660" do
      it "writes an image with Rock Ridge names, modes and volume id" do
        io = IO::Memory.new
        A::Writer.iso9660(io, volume_id: "cidata") do |iso|
          iso.add_file("meta-data", "instance-id: iid-1\n", mtime: Time.utc(2024, 5, 6))
          iso.add_file("user-data", "#cloud-config\n", mode: 0o600)
          iso.add_directory("sub")
          iso.add_file("sub/Mixed_Case.txt", "x")
          iso.add_symlink("sub/link", "../meta-data")
        end
        image = io.to_slice
        image.size.should be > 32768
        # Primary volume descriptor at sector 16: type 1, "CD001", volume id at 40.
        image[16 * 2048].should eq(1)
        String.new(image[16 * 2048 + 1, 5]).should eq("CD001")
        String.new(image[16 * 2048 + 40, 32]).strip.should eq("CIDATA")

        seen = {} of String => A::Entry
        bodies = {} of String => String
        A::Reader.open(IO::Memory.new(image)) do |archive|
          archive.each_entry do |entry|
            path = entry.path.lstrip("./")
            seen[path] = entry
            bodies[path] = archive.gets_to_end if entry.file?
          end
        end
        bodies["meta-data"].should eq("instance-id: iid-1\n")
        bodies["user-data"].should eq("#cloud-config\n")
        bodies["sub/Mixed_Case.txt"].should eq("x")
        # libarchive stores every file as read-only (0o444 here, whatever the mode given).
        seen["user-data"].mode.should eq(0o444)
        seen["meta-data"].mtime.should eq(Time.utc(2024, 5, 6))
        seen["sub/link"].symlink_target.should eq("../meta-data")
      end

      it "is recognised by file(1)" do
        path = File.tempname("archive-iso", ".iso")
        begin
          File.open(path, "w") do |file|
            A::Writer.iso9660(file, volume_id: "cidata") { |iso| iso.add_file("meta-data", "a: b\n") }
          end
          output = IO::Memory.new
          Process.run("/usr/bin/file", ["-b", path], output: output)
          output.to_s.should contain("ISO 9660 CD-ROM filesystem data")
          output.to_s.should contain("CIDATA")
          listing = IO::Memory.new
          Process.run("/usr/bin/bsdtar", ["-tf", path], output: listing)
          listing.to_s.should contain("meta-data")
        ensure
          File.delete?(path)
        end
      end

      it "streams a file from an IO" do
        io = IO::Memory.new
        payload = "z" * 100_000
        A::Writer.iso9660(io) { |iso| iso.add_file("data", payload.bytesize, IO::Memory.new(payload)) }
        A::Reader.open(IO::Memory.new(io.to_slice)) do |archive|
          entry = archive.next_entry.not_nil!
          entry = archive.next_entry.not_nil! if entry.directory? # "."
          entry.size.should eq(100_000)
          archive.gets_to_end.should eq(payload)
        end
      end

      it "raises WriteError when the source IO is short" do
        expect_raises(A::WriteError, /early/) do
          A::Writer.iso9660(IO::Memory.new) { |iso| iso.add_file("data", 10, IO::Memory.new("abc")) }
        end
      end

      it "raises WriteError carrying the sink IO error" do
        error = expect_raises(A::WriteError) do
          A::Writer.iso9660(FailingIO.new) { |iso| iso.add_file("a", "b") }
        end
        error.cause.should be_a(IO::Error)
      end
    end

    it "close is idempotent" do
      writer = A::Writer.iso9660(IO::Memory.new)
      writer.add_file("a", "b")
      writer.close
      writer.close
      writer.closed?.should be_true
    end
  {% else %}
    pending "requires FreeBSD"
  {% end %}
end
