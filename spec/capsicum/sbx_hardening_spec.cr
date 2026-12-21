require "../spec_helper"
require "../../src/freebsd/capsicum/integrate/file"
require "file_utils"

private def sbx_tmpdir(&)
  dir = File.tempname("sbxdir", "")
  Dir.mkdir(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir) rescue nil
  end
end

describe "capsicum sandbox hardening" do
  describe "Directory paths and open flags (SBX-10)" do
    it_on_capsicum "rejects a relative path with a NUL byte in every method" do
      sbx_tmpdir do |tmp|
        File.write(File.join(tmp, "evil"), "secret")
        dir = FreeBSD::Capsicum::Directory.open(tmp, rights: [:lookup, :read, :fstat, :unlinkat])
        begin
          expect_raises(ArgumentError) { dir.open_fd("evil\0.png") }
          expect_raises(ArgumentError) { dir.open("evil\0.png") }
          expect_raises(ArgumentError) { dir.info?("evil\0.png") }
          expect_raises(ArgumentError) { dir.exists?("evil\0.png") }
          expect_raises(ArgumentError) { dir.delete("evil\0.png") }
          expect_raises(ArgumentError) { dir.opendir_at("evil\0") }
          File.exists?(File.join(tmp, "evil")).should be_true
          # the same names without the NUL still work
          dir.exists?("evil").should be_true
        ensure
          dir.close
        end
      end
    end

    it_on_capsicum "rejects a NUL in a path routed through File.open / File.info? hooks" do
      sbx_tmpdir do |tmp|
        File.write(File.join(tmp, "evil"), "secret")
        dir = FreeBSD::Capsicum::Directory.open(tmp, rights: [:lookup, :read, :fstat, :unlinkat])
        FreeBSD::Capsicum.register_directory(dir)
        begin
          expect_raises(ArgumentError) { FreeBSD::Capsicum.directory_for("#{tmp}/evil\0.png") }
          expect_raises(ArgumentError) { Crystal::System::File.info?("#{tmp}/evil\0.png", true) }
          expect_raises(ArgumentError) { Crystal::System::File.delete("#{tmp}/evil\0.png", raise_on_missing: true) }
          File.exists?(File.join(tmp, "evil")).should be_true
          File.read("#{tmp}/evil").should eq("secret")
        ensure
          FreeBSD::Capsicum.unregister_directory(dir)
          dir.close
        end
      end
    end

    it_on_capsicum "nofollow: true refuses to write through a planted symlink" do
      sbx_tmpdir do |tmp|
        target = File.join(tmp, "target")
        File.write(target, "precious")
        File.symlink("target", File.join(tmp, "link"))
        dir = FreeBSD::Capsicum::Directory.open(tmp, rights: [:lookup, :read, :write, :create, :fstat, :seek, :fcntl, :ftruncate])
        begin
          expect_raises(::File::Error) { dir.open_fd("link", "w", nofollow: true) }
          File.read(target).should eq("precious")
          # without the option the link is followed and the target truncated
          fd = dir.open_fd("link", "w")
          LibC.close(fd)
          File.read(target).should eq("")
        ensure
          dir.close
        end
      end
    end

    it_on_capsicum "exclusive: true refuses to open an existing name and creates a new one" do
      sbx_tmpdir do |tmp|
        File.write(File.join(tmp, "taken"), "keep")
        dir = FreeBSD::Capsicum::Directory.open(tmp, rights: [:lookup, :read, :write, :create, :fstat, :seek, :fcntl, :ftruncate])
        begin
          expect_raises(::File::Error) { dir.open_fd("taken", "w", exclusive: true) }
          File.read(File.join(tmp, "taken")).should eq("keep")
          fd = dir.open_fd("fresh", "w", exclusive: true)
          LibC.close(fd)
          File.exists?(File.join(tmp, "fresh")).should be_true
          expect_raises(ArgumentError) { dir.open_fd("taken", "r", exclusive: true) }
        ensure
          dir.close
        end
      end
    end

    it_on_capsicum "keeps ordinary reads and writes working" do
      sbx_tmpdir do |tmp|
        dir = FreeBSD::Capsicum::Directory.open(tmp, rights: [:lookup, :read, :write, :create, :fstat, :seek, :fcntl, :ftruncate])
        begin
          dir.open("note.txt", "w", &.print("hello"))
          dir.open("note.txt") { |file| file.gets_to_end.should eq("hello") }
        ensure
          dir.close
        end
      end
    end
  end

  describe "descriptors and rights (SBX-14, SBX-16)" do
    it_on_capsicum "creates process descriptors close-on-exec by default" do
      pd = FreeBSD::Capsicum.pdfork { 0 }
      begin
        (LibC.fcntl(pd.fd, LibC::F_GETFD) & LibC::FD_CLOEXEC).should_not eq(0)
      ensure
        pd.wait
        pd.close
      end
    end

    it_on_capsicum "still allows an inheritable process descriptor with cloexec: false" do
      pd = FreeBSD::Capsicum.pdfork(cloexec: false) { 0 }
      begin
        (LibC.fcntl(pd.fd, LibC::F_GETFD) & LibC::FD_CLOEXEC).should eq(0)
      ensure
        pd.wait
        pd.close
      end
    end

    it_on_capsicum "mmap_x carries the rights of CAP_MMAP_X (mmap and seek)" do
      FreeBSD::Capsicum::Capability::Right::MmapX.value.should eq((1_u64 << 57) | 0x3c_u64)
      rights = FreeBSD::Capsicum::Capability::Rights.new(:mmap_x)
      rights.includes?(:mmap).should be_true
      rights.includes?(:seek).should be_true
    end
  end
end
