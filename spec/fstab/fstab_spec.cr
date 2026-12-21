require "../spec_helper"
require "file_utils"
require "../../src/freebsd/fstab"

private alias F = FreeBSD::Fstab

FSTAB_SAMPLE = <<-FSTAB
  # Device      Mountpoint  FStype  Options              Dump Pass#
  /dev/ada0p2   /           ufs     rw                   1    1
  /dev/ada0p3   none        swap    sw                   0    0

  tmpfs\t/tmp\ttmpfs\trw,size=1g,mode=1777\t0\t0
  /dev/x        /a\\040b     ufs     rw,noauto
  /dev/y        /y          ufs     noauto
  /dev/z        /z          ufs     xx
  host:/export  /net        nfs     rw,late              0    0 # trailing
  /dev/q        /q          ufs
  zroot/data    /data       zfs     ro                   x    0
  FSTAB

private def with_dir(&)
  dir = File.join(Dir.tempdir, "crspec_fstab_#{Process.pid}_#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

describe FreeBSD::Fstab do
  it "parses entries with typed fields" do
    table = F.parse(FSTAB_SAMPLE)
    root = table.find_file("/").not_nil!
    root.spec.should eq("/dev/ada0p2")
    root.vfstype.should eq("ufs")
    root.options.should eq(["rw"])
    root.kind.should eq(F::Kind::RW)
    {root.freq, root.passno}.should eq({1, 1})

    swap = table.find_spec("/dev/ada0p3").not_nil!
    swap.swap?.should be_true
    swap.kind.should eq(F::Kind::SW)

    tmp = table.find_file("/tmp").not_nil!
    tmp.option("size").should eq("1g")
    tmp.option("mode").should eq("1777")
    tmp.option?("size").should be_true
    tmp.option?("noauto").should be_false

    table.find_file("/net").not_nil!.late?.should be_true
    table.find_file("/net").not_nil!.network?.should be_true
    table.find_file("/data").not_nil!.freq.should eq(0) # "x" reads as 0, like atoi(3)
  end

  it "decodes vis encoded fields" do
    F.parse(FSTAB_SAMPLE).find_file("/a b").not_nil!.spec.should eq("/dev/x")
    F::Vis.decode("a\\040b\\\\c\\tx\\sy").should eq("a b\\c\tx y")
    F::Vis.encode("a b\\c\td").should eq("a\\040b\\134c\\011d")
    F::Vis.decode(F::Vis.encode("sp ace/\t/\\/é")).should eq("sp ace/\t/\\/é")
  end

  it "keeps the lines getfsent rejects and reports them" do
    table = F.parse(FSTAB_SAMPLE)
    rejected = table.rejected
    rejected.map(&.[0]).should eq([7, 10])
    rejected[0][2].should contain("rw, ro")
    rejected[1][2].should contain("four fields")
    table.to_s.should eq(FSTAB_SAMPLE)
  end

  it "raises on rejected lines in strict mode" do
    error = expect_raises(F::ParseError) { F.parse(FSTAB_SAMPLE, strict: true) }
    error.line_number.should eq(7)
    error.line.should contain("noauto")
    error.message.to_s.should contain("fstab:7")
  end

  it "classifies entries" do
    table = F.parse(FSTAB_SAMPLE)
    table.mountable.map(&.file).should eq(["/", "/tmp", "/net", "/data"])
    table.swap.map(&.spec).should eq(["/dev/ada0p3"])
    table.find_file("/z").not_nil!.kind.should eq(F::Kind::XX)
    table.find_file("/z").not_nil!.mountable?.should be_false
    table.size.should eq(7)
  end

  it "round-trips byte for byte, with and without a final newline" do
    F.parse(FSTAB_SAMPLE).to_s.should eq(FSTAB_SAMPLE)
    F.parse(FSTAB_SAMPLE + "\n").to_s.should eq(FSTAB_SAMPLE + "\n")
    F.parse("").to_s.should eq("")
  end

  it "rewrites only the entries that changed" do
    table = F.parse(FSTAB_SAMPLE)
    table.find_file("/tmp").not_nil!.set_option("size", "2g")
    table.find_file("/").not_nil!.passno = 1 # no change
    table.find_file("/net").not_nil!.set_option("noauto")
    lines = table.to_s.lines
    lines[0].should eq(FSTAB_SAMPLE.lines[0])
    lines[1].should eq(FSTAB_SAMPLE.lines[1])
    lines[4].should eq("tmpfs\t/tmp\ttmpfs\trw,size=2g,mode=1777\t0\t0")
    lines[8].should eq("host:/export\t/net\tnfs\trw,late,noauto\t0\t0")
    lines[9].should eq(FSTAB_SAMPLE.lines[9])
  end

  it "adds, replaces and deletes entries" do
    table = F.parse("/dev/ada0p2\t/\tufs\trw\t1\t1\n")
    table.add(F::Entry.new("/dev/da0p1", "/mnt/my disk", "ufs", "rw,noatime", 2, 2))
    table.set(F::Entry.new("tmpfs", "/tmp", "tmpfs", "rw,size=1g"))
    table.set(F::Entry.new("tmpfs", "/tmp", "tmpfs", "rw,size=2g"))
    table.set(F::Entry.new("/dev/ada0p2", "/", "ufs", "ro", 1, 1))
    table.to_s.should eq([
      "/dev/ada0p2\t/\tufs\tro\t1\t1",
      "/dev/da0p1\t/mnt/my\\040disk\tufs\trw,noatime\t2\t2",
      "tmpfs\t/tmp\ttmpfs\trw,size=2g\t0\t0",
      "",
    ].join('\n'))
    table.delete("/tmp").should be_true
    table.delete("/tmp").should be_false
    table.entries.map(&.file).should eq(["/", "/mnt/my disk"])

    # the written text parses back to the same entries
    F.parse(table.to_s).entries.should eq(table.entries)
  end

  it "replaces swap by spec" do
    table = F.parse("/dev/ada0p3\tnone\tswap\tsw\t0\t0\n")
    table.set(F::Entry.new("/dev/ada0p4", "none", "swap", "sw"))
    table.set(F::Entry.new("/dev/ada0p3", "none", "swap", "sw,late"))
    table.entries.map(&.spec).should eq(["/dev/ada0p3", "/dev/ada0p4"])
    table.delete("/dev/ada0p4").should be_true
  end

  it "writes atomically and only when the text changed" do
    with_dir do |dir|
      path = File.join(dir, "fstab")
      File.write(path, FSTAB_SAMPLE + "\n")
      File.chmod(path, 0o640)
      table = F.read(path)
      table.write.should be_false # unchanged

      table.set(F::Entry.new("tmpfs", "/var/tmp", "tmpfs", "rw"))
      table.write.should be_true
      table.write.should be_false
      File.info(path).permissions.value.should eq(0o640)
      F.entries(path).last.file.should eq("/var/tmp")
      Dir.children(dir).should eq(["fstab"])

      other = File.join(dir, "copy")
      table.write(other).should be_true
      File.read(other).should eq(File.read(path))
      F.find_file("/tmp", path).not_nil!.vfstype.should eq("tmpfs")
      F.find_spec("tmpfs", path).not_nil!.file.should eq("/tmp")
    end
  end

  it "raises for a missing file or a table without path" do
    expect_raises(File::NotFoundError) { F.read("/nonexistent/fstab") }
    expect_raises(F::Error) { F.parse("").write }
  end

  {% if flag?(:freebsd) %}
    it "agrees with getfsent(3) on what is an entry" do
      with_dir do |dir|
        path = File.join(dir, "fstab")
        File.write(path, FSTAB_SAMPLE + "\n")
        LibC.setfstab(path)
        LibC.setfsent
        theirs = [] of Array(String)
        begin
          # getfsent warns on stderr for the rejected lines
          while entry = LibC.getfsent
            e = entry.value
            theirs << [String.new(e.spec), String.new(e.file), String.new(e.vfstype),
                       String.new(e.mntops), String.new(e.type), e.freq.to_s, e.passno.to_s]
          end
        ensure
          LibC.endfsent
        end
        ours = F.read(path).reject(&.kind.try(&.xx?)).map do |e|
          [e.spec, e.file, e.vfstype, e.mntops, e.kind.not_nil!.keyword, e.freq.to_s, e.passno.to_s]
        end
        # libc resolves /dev/gpt labels to the device behind them and drops
        # the comma after a removed "rw" ("rw,late" -> "rwlate"): compare
        # around both.
        normalize = ->(rows : Array(Array(String))) do
          rows.map do |row|
            row = row.dup
            row[0] = "label" if row[0].starts_with?("/dev/gpt/") || row[0].starts_with?("/dev/ada")
            row[3] = row[3].delete(',')
            row
          end
        end
        normalize.call(ours).should eq(normalize.call(theirs))
      end
    end
  {% end %}
end

describe "FreeBSD::Fstab hardening" do
  it "refuses options and vfstype that would inject a line or field" do
    ["\n/dev/ada1 / ufs rw 1 1", "a b", "x#y", "a,b", "", "a\tb", "a\0b"].each do |bad|
      entry = F::Entry.new("/dev/ada0p2", "/data", "ufs", ["rw", bad])
      expect_raises(ArgumentError) { entry.to_s }
      expect_raises(ArgumentError) { F::Entry.new("/dev/ada0p2", "/data", "ufs").set_option(bad) }
    end
    ["ufs zfs", "ufs\n", "u#", "", "u,v"].each do |bad|
      expect_raises(ArgumentError) { F::Entry.new("/dev/ada0p2", "/data", bad).to_s }
    end
    expect_raises(ArgumentError) { F::Entry.new("", "/data", "ufs").to_s }
    expect_raises(ArgumentError) { F::Entry.new("/dev/x", "", "ufs").to_s }
  end

  it "encodes a leading # so the line is not a comment" do
    entry = F::Entry.new("#/dev/x", "#mnt", "ufs", "rw")
    line = entry.to_s
    line.should start_with("\\043")
    F::Entry.parse(line).not_nil!.spec.should eq("#/dev/x")
    F::Entry.parse(line).not_nil!.file.should eq("#mnt")
  end

  it "does not write anything when an entry is invalid" do
    with_dir do |dir|
      path = File.join(dir, "fstab")
      File.write(path, "/dev/a / ufs rw 1 1\n")
      table = F.read(path)
      table.set(F::Entry.new("/dev/b", "/b", "ufs", ["rw", "x\n/dev/c / ufs rw"]))
      expect_raises(ArgumentError) { table.write }
      File.read(path).should eq("/dev/a / ufs rw 1 1\n")
    end
  end

  it "does not replace a symlinked fstab unless asked" do
    with_dir do |dir|
      real = File.join(dir, "real")
      link = File.join(dir, "fstab")
      File.write(real, "/dev/a / ufs rw 1 1\n")
      File.symlink(real, link)
      table = F.read(link)
      table.set(F::Entry.new("/dev/b", "/b", "ufs", "rw"))
      expect_raises(FreeBSD::SafeFS::SymlinkError) { table.write }
      File.read(real).should eq("/dev/a / ufs rw 1 1\n")
      table.write(follow_symlinks: true).should be_true
      File.symlink?(link).should be_true
      File.read(real).should contain("/dev/b")
    end
  end
end

{% if flag?(:freebsd) %}
  lib LibC
    struct Fstab
      spec : UInt8*
      file : UInt8*
      vfstype : UInt8*
      mntops : UInt8*
      type : UInt8*
      freq : Int32
      passno : Int32
    end

    fun setfstab(path : UInt8*) : Void
    fun setfsent : Int32
    fun endfsent : Void
    fun getfsent : Fstab*
  end
{% end %}
