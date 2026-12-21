require "./spec_helper"

# The number of descriptors of this process that are the /dev/pf device
# (other descriptors open and close around the specs: only these count).
private def pf_open_fd_count : Int32
  device = uninitialized LibC::Stat
  return 0 if LibC.stat("/dev/pf", pointerof(device)) != 0
  (0...512).count do |fd|
    stat = uninitialized LibC::Stat
    LibC.fstat(fd, pointerof(stat)) == 0 && (stat.st_mode & LibC::S_IFMT) == LibC::S_IFCHR && stat.st_rdev == device.st_rdev
  end
end

describe "FreeBSD::PF device descriptor (PF-5)" do
  it "keeps no descriptor open between operations" do
    pending!("requires root and pf.ko") unless PF_ROOT && FreeBSD::PF.available?
    before = pf_open_fd_count
    FreeBSD::PF.running?
    FreeBSD::PF.rules("")
    pf_open_fd_count.should eq(before)
  end

  it "holds one descriptor for a with_device block and closes it afterwards" do
    pending!("requires root and pf.ko") unless PF_ROOT && FreeBSD::PF.available?
    before = pf_open_fd_count
    FreeBSD::PF.with_device do |descriptor|
      pf_open_fd_count.should eq(before + 1)
      FreeBSD::PF.running?
      FreeBSD::PF.with_device(&.should(eq(descriptor)))
      pf_open_fd_count.should eq(before + 1)
    end
    pf_open_fd_count.should eq(before)
  end

  it "holds one descriptor across a whole transaction and leaves none behind" do
    pending!("requires root and pf.ko") unless PF_ROOT && FreeBSD::PF.available?
    before = pf_open_fd_count
    FreeBSD::PF.load(PF_TEST_ANCHOR) { }
    pf_open_fd_count.should eq(before)
  ensure
    FreeBSD::PF.flush(PF_TEST_ANCHOR) if PF_ROOT && FreeBSD::PF.available?
  end

  it "does not leak a descriptor when the device cannot be opened" do
    pending!("runs unprivileged only") if PF_ROOT
    pending!("pf.ko is not loaded") unless FreeBSD::PF.available?
    before = pf_open_fd_count
    2.times { expect_raises(FreeBSD::PF::Error) { FreeBSD::PF.running? } }
    expect_raises(FreeBSD::PF::Error) { FreeBSD::PF.with_device { } }
    pf_open_fd_count.should eq(before)
  end

  it "keeps PF.close as a harmless no-op" do
    FreeBSD::PF.close
    FreeBSD::PF.close
  end
end
