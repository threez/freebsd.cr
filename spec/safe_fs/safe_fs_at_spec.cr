require "spec"
require "file_utils"
require "../../src/freebsd/safe_fs"

private alias SfsAt = FreeBSD::SafeFS

private def with_at_dirs(&)
  base = File.join(Dir.tempdir, "safefs-at-#{Random::Secure.hex(4)}")
  root = File.join(base, "root")
  outside = File.join(base, "outside")
  Dir.mkdir_p(root)
  Dir.mkdir_p(outside)
  File.write(File.join(outside, "secret"), "SECRET")
  fd = SfsAt.open_dir(root)
  begin
    yield fd, root, outside
  ensure
    LibC.close(fd)
    FileUtils.rm_rf(base)
  end
end

describe "FreeBSD::SafeFS descriptor-rooted variants" do
  it "writes and reads below a root descriptor, creating parents" do
    with_at_dirs do |fd, root, _outside|
      SfsAt.write_file_at(fd, "var/db/x", "hello", create: true, mode: 0o600)
      File.read(File.join(root, "var/db/x")).should eq("hello")
      (File.info(File.join(root, "var/db/x")).permissions.value & 0o777).should eq(0o600)
      SfsAt.read_file_at(fd, "/var/db/x").should eq("hello")
      SfsAt.read_file_at(fd, "var/db/missing").should be_nil
      expect_raises(SfsAt::TooLargeError) { SfsAt.read_file_at(fd, "var/db/x", max: 2) }
    end
  end

  it "refuses dot-dot, the root itself and NUL bytes" do
    with_at_dirs do |fd, _root, outside|
      expect_raises(SfsAt::PathError) { SfsAt.write_file_at(fd, "a/../../outside/x", "x") }
      expect_raises(SfsAt::PathError) { SfsAt.write_file_at(fd, "/", "x") }
      expect_raises(SfsAt::PathError) { SfsAt.read_file_at(fd, "a\0b") }
      File.exists?(File.join(outside, "x")).should be_false
    end
  end

  it "does not follow a hostile symlink tree" do
    with_at_dirs do |fd, root, outside|
      File.symlink(outside, File.join(root, "etc"))
      File.symlink(File.join(outside, "secret"), File.join(root, "f"))
      File.symlink("/etc", File.join(root, "abs"))
      expect_raises(SfsAt::SymlinkError) { SfsAt.write_file_at(fd, "etc/passwd", "x") }
      expect_raises(SfsAt::SymlinkError) { SfsAt.write_file_at(fd, "etc/sub/x", "x", create: true) }
      expect_raises(SfsAt::SymlinkError) { SfsAt.write_file_at(fd, "f", "pwned") }
      expect_raises(SfsAt::SymlinkError) { SfsAt.read_file_at(fd, "f") }
      expect_raises(SfsAt::SymlinkError) { SfsAt.read_file_at(fd, "abs/passwd", resolve: SfsAt::Resolve::Beneath) }
      expect_raises(SfsAt::SymlinkError) { SfsAt.open_beneath_at(fd, "f") }
      expect_raises(SfsAt::SymlinkError) { SfsAt.list_at(fd, "etc") }
      expect_raises(SfsAt::SymlinkError) { SfsAt.mkdir_p_at(fd, "etc/new") }
      File.exists?(File.join(outside, "passwd")).should be_false
      Dir.exists?(File.join(outside, "sub")).should be_false
      Dir.exists?(File.join(outside, "new")).should be_false
      File.read(File.join(outside, "secret")).should eq("SECRET")
    end
  end

  it "lets a relative symlink that stays inside work with Resolve::Beneath only" do
    with_at_dirs do |fd, root, _outside|
      Dir.mkdir_p(File.join(root, "usr/home/alice"))
      File.symlink("usr/home", File.join(root, "home"))
      SfsAt.write_file_at(fd, "home/alice/f", "in", resolve: SfsAt::Resolve::Beneath)
      File.read(File.join(root, "usr/home/alice/f")).should eq("in")
      expect_raises(SfsAt::SymlinkError) { SfsAt.write_file_at(fd, "home/alice/g", "x") }
    end
  end

  it "opens a file and removes trees without leaving the root" do
    with_at_dirs do |fd, root, outside|
      SfsAt.mkdir_p_at(fd, "a/b/c")
      File.write(File.join(root, "a/b/c/file"), "x")
      File.symlink(outside, File.join(root, "a/b/link"))
      file = SfsAt.open_beneath_at(fd, "a/b/c/file")
      file.gets_to_end.should eq("x")
      file.close
      SfsAt.list_at(fd, "a/b").sort!.should eq(["c", "link"])
      SfsAt.list_at(fd).should eq(["a"])
      SfsAt.list_at(fd, "a/b", max_entries: 2).size.should eq(2)
      expect_raises(SfsAt::TooLargeError) { SfsAt.list_at(fd, "a/b", max_entries: 1) }

      SfsAt.remove_tree_at(fd, "a").should be_true
      SfsAt.remove_tree_at(fd, "a").should be_false
      File.exists?(File.join(root, "a")).should be_false
      File.read(File.join(outside, "secret")).should eq("SECRET")
    end
  end
end
