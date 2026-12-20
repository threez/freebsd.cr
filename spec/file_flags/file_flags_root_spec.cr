require "./spec_helper"

private alias FF = FreeBSD::FileFlags
private alias Flag = FreeBSD::FileFlags::Flag

# Root-only (CI): the system flags. Every file is created in a temporary
# directory and its flags cleared again in `ensure`.
describe "FreeBSD::FileFlags (root)" do
  it "sets schg and refuses changes until it is cleared" do
    pending!("requires root") unless FLAGS_ROOT
    level = FF.securelevel || -1
    with_flag_file do |path|
      begin
        FF.add(path, Flag::SysImmutable)
      rescue FF::NotSupportedError
        pending!("no flags on #{Dir.tempdir}")
      end
      begin
        got(path).to_s.should eq("schg")
        expect_raises(File::Error) { File.write(path, "changed") }
        expect_raises(File::Error) { File.delete(path) }
        expect_raises(File::Error) { File.rename(path, path + ".moved") }
        FF.modify(path, "nodump").should eq(Flag::SysImmutable | Flag::NoDump)
      ensure
        if level <= 0
          FF.remove(path, Flag::SysImmutable)
          got(path).should eq(Flag::NoDump)
        end
      end
    end
  end

  it "raises SecurelevelError at a raised securelevel" do
    pending!("requires root") unless FLAGS_ROOT
    level = FF.securelevel || -1
    pending!("securelevel is #{level}, not raised") unless level > 0
    with_flag_file do |path|
      error = expect_raises(FF::SecurelevelError) { FF.add(path, Flag::SysImmutable) }
      error.securelevel.should eq(level)
      error.errno.should eq(Errno::EPERM)
      FF.add(path, Flag::NoDump).should eq(Flag::NoDump) # user flags still work
    end
  end

  it "sets uappnd and keeps append-only semantics" do
    pending!("requires root") unless FLAGS_ROOT
    with_flag_file do |path|
      begin
        FF.set(path, Flag::UserAppend)
      rescue FF::NotSupportedError
        pending!("no flags on #{Dir.tempdir}")
      end
      expect_raises(File::Error) { File.write(path, "overwritten") }
      File.open(path, "a") { |file| file << "+more" }
      File.read(path).should eq("data+more")
    end
  end
end
