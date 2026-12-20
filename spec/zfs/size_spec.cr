require "../spec_helper"
require "../../src/freebsd/zfs"

describe "FreeBSD::ZFS helpers" do
  it "accepts sizes as integers or strings" do
    FreeBSD::ZFS.size_bytes(1024).should eq(1024_u64)
    expect_raises(FreeBSD::ZFS::InvalidError) { FreeBSD::ZFS.size_bytes(-1) }
  end

  it "waits for a path" do
    path = File.join(Dir.tempdir, "crzfs_wait_#{Process.pid}")
    File.delete?(path)
    spawn do
      sleep 100.milliseconds
      File.write(path, "")
    end
    begin
      FreeBSD::ZFS.wait_for_path(path, 5.seconds).should eq(path)
      File.delete(path)
      expect_raises(FreeBSD::ZFS::TimeoutError) { FreeBSD::ZFS.wait_for_path(path, 100.milliseconds) }
    ensure
      File.delete?(path)
    end
  end
end
