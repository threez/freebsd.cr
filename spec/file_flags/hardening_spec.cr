require "./spec_helper"

describe "FreeBSD::FileFlags hardening" do
  it "refuses a NUL byte in a path" do
    {% if flag?(:freebsd) %}
      expect_raises(ArgumentError, /NUL/) { FreeBSD::FileFlags.get("/tmp/a\0/../etc/passwd") }
      expect_raises(ArgumentError, /NUL/) { FreeBSD::FileFlags.set("/tmp/a\0b", FreeBSD::FileFlags::Flag::NoDump) }
      expect_raises(ArgumentError, /NUL/) { FreeBSD::FileFlags.add("/tmp/a\0b", FreeBSD::FileFlags::Flag::NoDump) }
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end

  it "changes flags through one descriptor and still works for a normal file" do
    {% if flag?(:freebsd) %}
      with_flag_file do |path|
        # nodump needs no privilege on a file we own
        flags = FreeBSD::FileFlags.add(path, FreeBSD::FileFlags::Flag::NoDump)
        flags.no_dump?.should be_true
        FreeBSD::FileFlags.get(path).no_dump?.should be_true
        FreeBSD::FileFlags.remove(path, FreeBSD::FileFlags::Flag::NoDump).no_dump?.should be_false
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end

  it "does not block on a FIFO" do
    {% if flag?(:freebsd) %}
      dir = File.join(Dir.tempdir, "crspec_flags_fifo_#{Process.pid}_#{Random.rand(1_000_000)}")
      Dir.mkdir_p(dir)
      begin
        fifo = File.join(dir, "fifo")
        LibC.mkfifo(fifo, 0o600).should eq(0)
        FreeBSD::FileFlags.add(fifo, FreeBSD::FileFlags::Flag::NoDump).no_dump?.should be_true
      ensure
        FileUtils.rm_rf(dir)
      end
    {% else %}
      pending!("FreeBSD only")
    {% end %}
  end
end
