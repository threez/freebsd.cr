require "spec"
require "file_utils"
require "../../src/freebsd/safe_fs"
require "../../src/freebsd/atomic_file"

private alias S = FreeBSD::SafeFS
private alias A = FreeBSD::AtomicFile

private def with_dirs(&)
  base = File.join(Dir.tempdir, "safefs-#{Random::Secure.hex(4)}")
  root = File.join(base, "root")
  outside = File.join(base, "outside")
  Dir.mkdir_p(root)
  Dir.mkdir_p(outside)
  File.write(File.join(outside, "secret"), "SECRET")
  begin
    yield root, outside
  ensure
    FileUtils.rm_rf(base)
  end
end

describe FreeBSD::SafeFS do
  it "rejects NUL bytes, empty names and dot-dot" do
    expect_raises(S::PathError, /NUL/) { S.check_string!("a\0b") }
    expect_raises(S::PathError) { S.check_string!("") }
    expect_raises(S::PathError, /\.\./) { S.components("a/../b") }
    S.components("/a//./b/").should eq(["a", "b"])
  end

  it "writes below a root and refuses a symlinked intermediate directory" do
    with_dirs do |root, outside|
      File.symlink(outside, File.join(root, "etc"))
      expect_raises(S::SymlinkError) { S.write_file(root, "etc/passwd", "x") }
      File.exists?(File.join(outside, "passwd")).should be_false
      expect_raises(S::PathError) { S.write_file(root, "a/../../outside/x", "x") }
      expect_raises(S::PathError) { S.write_file(root, "/", "x") }
    end
  end

  it "creates missing parents only as real directories" do
    with_dirs do |root, outside|
      S.write_file(root, "var/db/x", "hello", create: true)
      File.read(File.join(root, "var/db/x")).should eq("hello")
      File.info(File.join(root, "var")).directory?.should be_true
      File.symlink(outside, File.join(root, "link"))
      expect_raises(S::SymlinkError) { S.write_file(root, "link/sub/x", "x", create: true) }
      Dir.exists?(File.join(outside, "sub")).should be_false
    end
  end

  it "does not follow a symlink as the last component" do
    with_dirs do |root, outside|
      File.symlink(File.join(outside, "secret"), File.join(root, "f"))
      expect_raises(S::SymlinkError) { S.write_file(root, "f", "pwned") }
      expect_raises(S::SymlinkError) { S.read_file(root, "f") }
      File.read(File.join(outside, "secret")).should eq("SECRET")
    end
  end

  it "reads a file, nil when missing, and honours the size limit and FIFOs" do
    with_dirs do |root, _|
      S.read_file(root, "none").should be_nil
      File.write(File.join(root, "a"), "12345")
      S.read_file(root, "a").should eq("12345")
      expect_raises(S::TooLargeError) { S.read_file(root, "a", max: 4) }
      fifo = File.join(root, "fifo")
      Process.run("/usr/bin/mkfifo", [fifo]).success?.should be_true
      expect_raises(S::NotRegularError) { S.read_file(root, "fifo") }
    end
  end

  it "opens a file once, without following the last component or leaving the root" do
    with_dirs do |root, outside|
      File.write(File.join(root, "a"), "data")
      File.symlink(File.join(outside, "secret"), File.join(root, "link"))
      File.symlink(outside, File.join(root, "dir"))
      file = S.open_beneath(root, "a")
      begin
        file.gets_to_end.should eq("data")
      ensure
        file.close
      end
      expect_raises(S::SymlinkError) { S.open_beneath(root, "link") }
      expect_raises(S::SymlinkError) { S.open_beneath(root, "dir/secret") }
      expect_raises(S::PathError) { S.open_beneath(root, "../outside/secret") }
      Dir.mkdir(File.join(root, "sub"))
      directory = S.open_beneath(root, "sub", S::O_DIRECTORY)
      directory.close
    end
  end

  it "removes a tree without following links out of it" do
    with_dirs do |root, outside|
      Dir.mkdir_p(File.join(root, "home/u/sub"))
      File.write(File.join(root, "home/u/sub/f"), "x")
      File.symlink(outside, File.join(root, "home/u/out"))
      File.symlink("/", File.join(root, "home/u/slash"))
      S.remove_tree(root, "home/u").should be_true
      Dir.exists?(File.join(root, "home/u")).should be_false
      File.read(File.join(outside, "secret")).should eq("SECRET")
      S.remove_tree(root, "home/u").should be_false
      expect_raises(S::PathError) { S.remove_tree(root, ".") }
      expect_raises(S::PathError) { S.remove_tree(root, "..") }
    end
  end

  it "removes a tree deeper than any path or descriptor limit" do
    with_dirs do |root, _outside|
      fd = S.open_dir(root)
      begin
        5000.times do
          S::LibSafeFS.mkdirat(fd, "d", 0o755).should eq(0)
          inner = S::LibSafeFS.openat(fd, "d", S::O_DIRECTORY)
          inner.should be >= 0
          LibC.close(fd)
          fd = inner
        end
      ensure
        LibC.close(fd)
      end
      S.remove_tree(root, "d").should be_true
      Dir.children(root).should be_empty
    end
  end

  it "stops at max_entries and goes on when called again" do
    with_dirs do |root, _outside|
      Dir.mkdir_p(File.join(root, "t/sub"))
      5.times { |i| File.write(File.join(root, "t/sub/#{i}"), "x") }
      File.write(File.join(root, "t/f"), "x")
      expect_raises(S::TooLargeError) { S.remove_tree(root, "t", max_entries: 4) }
      Dir.exists?(File.join(root, "t")).should be_true
      S.remove_tree(root, "t", max_entries: 7).should be_true
      Dir.exists?(File.join(root, "t")).should be_false
    end
  end

  it "does not remove through a symlinked parent" do
    with_dirs do |root, outside|
      File.symlink(outside, File.join(root, "link"))
      expect_raises(S::SymlinkError) { S.remove_tree(root, "link/secret") }
      File.exists?(File.join(outside, "secret")).should be_true
      # a symlink itself is just unlinked
      S.remove_tree(root, "link").should be_true
      File.exists?(File.join(outside, "secret")).should be_true
    end
  end

  it "lets Beneath use links that stay inside the root, and only those" do
    with_dirs do |root, outside|
      Dir.mkdir_p(File.join(root, "usr/local/etc"))
      File.symlink("usr/local/etc", File.join(root, "etc"))
      File.symlink(outside, File.join(root, "abs"))
      File.symlink("../outside", File.join(root, "up"))
      S.write_file(root, "etc/x", "in", resolve: S::Resolve::Beneath)
      File.read(File.join(root, "usr/local/etc/x")).should eq("in")
      expect_raises(S::SymlinkError) { S.write_file(root, "abs/x", "no", resolve: S::Resolve::Beneath) }
      expect_raises(S::SymlinkError) { S.write_file(root, "up/x", "no", resolve: S::Resolve::Beneath) }
      File.exists?(File.join(outside, "x")).should be_false
      # strict mode refuses even the harmless one
      expect_raises(S::SymlinkError) { S.write_file(root, "etc/y", "no") }
    end
  end

  it "makes directories as real directories" do
    with_dirs do |root, outside|
      S.mkdir_p(root, "a/b/c", mode: 0o700)
      File.info(File.join(root, "a/b/c")).permissions.value.should eq(0o700)
      File.symlink(outside, File.join(root, "l"))
      expect_raises(S::SymlinkError) { S.mkdir_p(root, "l/x") }
    end
  end
end

describe "FreeBSD::SafeFS.mkdir_p owner" do
  it "raises when the owner cannot be set instead of leaving the wrong one" do
    pending!("needs an unprivileged user") if LibC.getuid == 0
    with_dirs do |root, _|
      expect_raises(S::Error, /fchown/) { S.mkdir_p(root, "a", owner: {0, 0}) }
      Dir.exists?(File.join(root, "a")).should be_false
    end
  end
end

describe FreeBSD::AtomicFile do
  it "refuses a symlink at the target and leaves the target alone" do
    with_dirs do |_, outside|
      target = File.join(outside, "secret")
      link = File.join(outside, "link")
      File.symlink(target, link)
      expect_raises(S::SymlinkError) { A.write_if_changed(link, "new") }
      File.read(target).should eq("SECRET")
      File.symlink?(link).should be_true
    end
  end

  it "writes through a symlink only when asked, to the resolved target" do
    with_dirs do |_, outside|
      target = File.join(outside, "secret")
      link = File.join(outside, "link")
      File.symlink(target, link)
      A.write_if_changed(link, "new", follow_symlinks: true).should be_true
      File.read(target).should eq("new")
      File.symlink?(link).should be_true
    end
  end

  it "refuses what is not a regular file" do
    with_dirs do |root, _|
      Dir.mkdir(File.join(root, "d"))
      expect_raises(S::NotRegularError) { A.write_if_changed(File.join(root, "d"), "x") }
    end
  end

  it "stays below a root and does not follow links in it" do
    with_dirs do |root, outside|
      File.symlink(outside, File.join(root, "etc"))
      expect_raises(S::SymlinkError) { A.write_if_changed("etc/rc.conf", "x", root: root) }
      File.exists?(File.join(outside, "rc.conf")).should be_false
      expect_raises(S::PathError) { A.write_if_changed("../outside/secret", "x", root: root) }
      A.write_if_changed("rc.conf", "x\n", root: root).should be_true
      File.read(File.join(root, "rc.conf")).should eq("x\n")
    end
  end

  it "rejects a NUL byte in the path" do
    expect_raises(S::PathError) { A.write_if_changed("/tmp/a\0b", "x") }
  end

  it "keeps mode, does not touch a hard link's other name, leaves no temp file" do
    with_dirs do |root, _|
      path = File.join(root, "f")
      other = File.join(root, "hard")
      File.write(path, "old")
      File.chmod(path, 0o640)
      File.link(path, other)
      A.write_if_changed(path, "new").should be_true
      File.read(path).should eq("new")
      File.read(other).should eq("old")
      File.info(path).permissions.value.should eq(0o640)
      A.write_if_changed(path, "new").should be_false
      Dir.children(root).sort!.should eq(["f", "hard"])
    end
  end

  it "creates parents only when asked" do
    with_dirs do |root, _|
      path = File.join(root, "a/b/f")
      expect_raises(Exception) { A.write_if_changed(path, "x") }
      A.write_if_changed(path, "x", create_parents: true).should be_true
    end
  end

  it "creates a new file with the requested mode (not the umask's)" do
    with_dirs do |root, _|
      path = File.join(root, "secret.key")
      A.write_if_changed(path, "k", 0o600).should be_true
      File.info(path).permissions.value.should eq(0o600)
      other = File.join(root, "pub")
      A.write_if_changed(other, "k", 0o644).should be_true
      File.info(other).permissions.value.should eq(0o644)
    end
  end

  it "applies a requested mode to a file that already holds the content" do
    with_dirs do |root, _|
      path = File.join(root, "secret.key")
      File.write(path, "k", perm: 0o644)
      A.write_if_changed(path, "k").should be_false
      A.write_if_changed(path, "k", 0o600).should be_true
      File.info(path).permissions.value.should eq(0o600)
      A.write_if_changed(path, "k", 0o600).should be_false
    end
  end
end
