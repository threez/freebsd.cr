require "./spec_helper"
require "file_utils"

private alias L = FreeBSD::Kenv::LoaderConf

private LOADER_SAMPLE = <<-CONF
  # boot options
  autoboot_delay="5"   # seconds
  kern.racct.enable=1 # accounting
  net.fibs = "2"

  zfs_load="YES"
  CONF

describe FreeBSD::Kenv::LoaderConf do
  it "parses assignments, quoted and bare, ignoring comments" do
    conf = L.parse(LOADER_SAMPLE + "\n")
    conf.get?("autoboot_delay").should eq("5")
    conf.get?("kern.racct.enable").should eq("1")
    conf["net.fibs"].should eq("2")
    conf["zfs_load"].should eq("YES")
    conf["boot"]?.should be_nil
    expect_raises(KeyError) { conf["nope"] }
    conf.to_h.should eq({"autoboot_delay" => "5", "kern.racct.enable" => "1", "net.fibs" => "2", "zfs_load" => "YES"})
  end

  it "uses the last assignment of a name" do
    L.parse("a=1\na=2\n").get?("a").should eq("2")
  end

  it "round-trips text unchanged" do
    L.parse(LOADER_SAMPLE + "\n").to_s.should eq(LOADER_SAMPLE + "\n")
    L.parse("").to_s.should eq("")
  end

  it "leaves a line alone when the value is already set" do
    conf = L.parse(LOADER_SAMPLE + "\n")
    conf.set("autoboot_delay", "5").should be_false
    conf.to_s.should eq(LOADER_SAMPLE + "\n")
  end

  it "rewrites a changed assignment keeping other lines" do
    conf = L.parse(LOADER_SAMPLE + "\n")
    conf.set("autoboot_delay", "10").should be_true
    conf.lines[1].should eq(%(autoboot_delay="10"))
    conf.lines.size.should eq(6)
    conf.set("new.tunable", "x").should be_true
    conf.lines.last.should eq(%(new.tunable="x"))
    conf.get?("new.tunable").should eq("x")
  end

  it "collapses duplicate assignments" do
    conf = L.parse("a=1\n# c\na=2\n")
    conf.set("a", "3").should be_true
    conf.to_s.should eq(%(# c\na="3"\n))
  end

  it "unsets every assignment" do
    conf = L.parse("a=1\nb=2\na=3\n")
    conf.unset("a").should be_true
    conf.to_s.should eq("b=2\n")
    conf.unset("a").should be_false
  end

  it "rejects values and names it cannot write" do
    conf = L.new
    expect_raises(FreeBSD::Kenv::InvalidError) { conf.set("a", %(x"y)) }
    expect_raises(FreeBSD::Kenv::InvalidError) { conf.set("a", "x\ny") }
    expect_raises(FreeBSD::Kenv::InvalidError) { conf.set("bad name", "x") }
  end

  it "reads, updates and writes files only when changed" do
    dir = File.tempname("crkenv_conf")
    Dir.mkdir_p(dir)
    begin
      path = File.join(dir, "loader.conf")
      L.read(path).to_h.should be_empty # missing file
      L.update(path, &.set("a", "1")).should be_true
      File.read(path).should eq(%(a="1"\n))
      mtime = File.info(path).modification_time
      sleep 20.milliseconds
      L.update(path, &.set("a", "1")).should be_false
      File.info(path).modification_time.should eq(mtime)
      L.update(path) { |conf| conf.set("b", "2"); conf.unset("a") }.should be_true
      File.read(path).should eq(%(b="2"\n))
      none = File.join(dir, "none.conf")
      L.update(none) { }.should be_false
      File.exists?(none).should be_false
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end

describe "FreeBSD::Kenv::LoaderConf hardening (SYS-13)" do
  it "does not follow a symlink at loader.conf for reading or writing" do
    dir = File.tempname("crkenv_sym")
    Dir.mkdir_p(dir)
    begin
      target = File.join(dir, "target")
      File.write(target, %(secret="1"\n))
      link = File.join(dir, "loader.conf")
      File.symlink(target, link)
      expect_raises(FreeBSD::SafeFS::SymlinkError) { L.read(link) }
      expect_raises(FreeBSD::SafeFS::SymlinkError) { L.update(link, &.set("a", "1")) }
      File.read(target).should eq(%(secret="1"\n)) # untouched, link still a link
      File.symlink?(link).should be_true

      # explicit opt-in resolves the link once
      L.read(link, follow_symlinks: true)["secret"].should eq("1")
      L.update(link, follow_symlinks: true, &.set("a", "2")).should be_true
      File.read(target).should contain(%(a="2"))
      File.symlink?(link).should be_true
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  it "does not block on a FIFO or accept a NUL path" do
    dir = File.tempname("crkenv_fifo")
    Dir.mkdir_p(dir)
    begin
      fifo = File.join(dir, "loader.conf")
      {% if flag?(:freebsd) %}
        LibC.mkfifo(fifo, 0o600).should eq(0)
        expect_raises(FreeBSD::SafeFS::NotRegularError) { L.read(fifo) }
      {% end %}
      expect_raises(FreeBSD::Kenv::InvalidError) { L.read("#{dir}/loader.conf\0x") }
      expect_raises(FreeBSD::Kenv::InvalidError) { L.parse("").write("#{dir}/x\0y") }
    ensure
      FileUtils.rm_rf(dir)
    end
  end

  it "refuses a carriage return in a value" do
    expect_raises(FreeBSD::Kenv::InvalidError) { L.new.set("a", "x\rb=1") }
  end
end
