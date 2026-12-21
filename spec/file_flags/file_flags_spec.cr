require "./spec_helper"

private alias FF = FreeBSD::FileFlags
private alias Flag = FreeBSD::FileFlags::Flag

describe FreeBSD::FileFlags do
  describe "keywords (pure Crystal)" do
    it "parses chflags(1) lists" do
      change = FF.parse("nodump,uchg")
      change.set.should eq(Flag::NoDump | Flag::UserImmutable)
      change.clear.should eq(Flag::None)

      change = FF.parse("nouchg dump,schange")
      change.set.should eq(Flag::SysImmutable)
      change.clear.should eq(Flag::UserImmutable | Flag::NoDump)

      FF.parse("").set.should eq(Flag::None)
      FF.parse("nodump,nonodump").clear.should eq(Flag::NoDump)
      expect_raises(FF::InvalidError, /unknown file flag "bogus"/) { FF.parse("uchg,bogus") }
    end

    it "applies a change to current flags" do
      change = FF.parse("uchg,nodump,noopaque")
      change.apply(Flag::Opaque | Flag::UserAppend).should eq(Flag::UserImmutable | Flag::NoDump | Flag::UserAppend)
    end

    it "writes keywords in fflagstostr(3) order" do
      (Flag::SysImmutable | Flag::NoDump | Flag::UserImmutable).to_s.should eq("schg,uchg,nodump")
      Flag::None.to_s.should eq("")
      (Flag::Compressed | Flag::Tracked).to_s.should eq("")
      Flag::SysImmutable.system_flags?.should be_true
      Flag::UserImmutable.system_flags?.should be_false
    end

    it "agrees with libc on every flag and alias" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      FF::KEYWORDS.each do |flag, word|
        libc_flags_string(flag.value).should eq(word)
      end
      all = FF::KEYWORDS.keys.reduce(Flag::None) { |sum, flag| sum | flag }
      all.to_s.should eq(libc_flags_string(all.value))

      FF::ALIASES.each do |word, flag|
        text = word.to_unsafe
        set = 0_u64
        clr = 0_u64
        LibC.strtofflags(pointerof(text), pointerof(set), pointerof(clr)).should eq(0)
        {set, clr}.should eq({flag.value.to_u64, 0_u64})
      end
    end
  end

  describe "on files" do
    it "reads, sets and clears user flags" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      with_flag_file do |path|
        got(path).should eq(Flag::None)
        begin
          FF.add(path, Flag::NoDump)
        rescue FF::NotSupportedError
          pending!("the file system of #{Dir.tempdir} keeps no flags")
        end
        got(path).to_s.should eq("nodump")
        (FF.get(path).value & 1).should eq(1) # UF_NODUMP

        FF.modify(path, "hidden")
        got(path).to_s.should eq("hidden,nodump")
        FF.remove(path, Flag::NoDump)
        got(path).should eq(Flag::Hidden)
        FF.modify(path, "nohidden")
        got(path).should eq(Flag::None)
        FF.modify(path, "nodump")
        FF.modify(path, "dump")
        got(path).should eq(Flag::None)
      end
    end

    # ZFS in a jail refuses uchg, uappnd and uunlnk (EOPNOTSUPP).
    it "sets immutable and append-only flags where the file system keeps them" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      with_flag_file do |path|
        begin
          FF.modify(path, "uchg,nodump")
        rescue FF::NotSupportedError
          pending!("the file system of #{Dir.tempdir} keeps no uchg")
        end
        got(path).to_s.should eq("uchg,nodump")
        expect_raises(File::Error) { File.write(path, "changed") }
        File.read(path).should eq("data")

        FF.remove(path, Flag::UserImmutable)
        got(path).should eq(Flag::NoDump)
        FF.set(path, Flag::UserAppend)
        got(path).should eq(Flag::UserAppend)
        FF.modify(path, "0")
        got(path).should eq(Flag::None)
        FF.modify(path, "3")
        got(path).should eq(Flag::NoDump | Flag::UserImmutable)
      end
    end

    it "works on an open file" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      with_flag_file do |path|
        File.open(path) do |file|
          begin
            FF.add(file, Flag::NoDump)
          rescue FF::NotSupportedError
            pending!("no flags here")
          end
          got(file).should eq(Flag::NoDump)
          got(path).should eq(Flag::NoDump)
          (FF.modify(file, "nodump") & ~Flag::UserArchive).should eq(Flag::NoDump) # nothing to change
          (FF.remove(file, Flag::NoDump) & ~Flag::UserArchive).should eq(Flag::None)
        end
      end
    end

    it "does not follow a symlink by default, only with follow: true (FS-7)" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      with_flag_file do |path|
        link = path + ".link"
        File.symlink(path, link)
        begin
          FF.set(path, Flag::NoDump)
        rescue FF::NotSupportedError
          pending!("no flags here")
        end
        got(link, follow: true).should eq(Flag::NoDump)
        got(link).should eq(Flag::None)
        # the read-modify-write helpers do not reach the target either
        begin
          FF.add(link, Flag::UserArchive)
        rescue FF::Error
          # lchflags is not supported on symlinks here
        end
        got(path).should eq(Flag::NoDump)
        begin
          FF.set(link, Flag::UserImmutable)
        rescue FF::NotSupportedError
          pending!("lchflags is not supported on symlinks here (ZFS)")
        end
        got(link).should eq(Flag::UserImmutable)
        got(path).should eq(Flag::NoDump)
        FF.set(link, Flag::None)
      end
    end

    it "raises typed errors" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      expect_raises(FF::NotFoundError, /No such file/) { got("/nonexistent/file") }
      expect_raises(FF::NotFoundError) { FF.set("/nonexistent/file", Flag::NoDump) }
      expect_raises(FF::NotFoundError) { FF.set("/nonexistent/file", Flag::NoDump, follow: false) }
      error = expect_raises(FF::Error) { got("/nonexistent/file") }
      error.errno.should eq(Errno::ENOENT)
      error.op.should eq("stat")
      # system flags need root
      unless FLAGS_ROOT
        with_flag_file do |path|
          expect_raises(FF::PermissionError) { FF.add(path, Flag::SysImmutable) }
        end
        expect_raises(FF::PermissionError) { FF.set("/etc/passwd", Flag::NoDump) }
      end
    end

    it "reads the securelevel" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      FF.securelevel.should eq(`/sbin/sysctl -n kern.securelevel`.strip.to_i)
    end
  end

  {% unless flag?(:freebsd) %}
    it "raises UnsupportedPlatformError off FreeBSD" do
      expect_raises(FF::UnsupportedPlatformError) { got("/") }
    end
  {% end %}
end
