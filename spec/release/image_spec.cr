require "./spec_helper"

private alias R = FreeBSD::Release

describe FreeBSD::Release::Image do
  it "builds the file name and URL of a cloud-init release image" do
    image = R::Image.release("15.2", flavor: R::Flavor::CloudInit)
    image.file_name.should eq("FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz")
    image.release_name.should eq("15.2-RELEASE")
    image.raw_file_name.should eq("FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw")
    image.directory_url.should eq("https://download.freebsd.org/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest")
    image.url.should eq("https://download.freebsd.org/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest/FreeBSD-15.2-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz")
    image.checksum_url.should eq("https://download.freebsd.org/releases/VM-IMAGES/15.2-RELEASE/amd64/Latest/CHECKSUM.SHA256")
    image.checksum_url(R::Algorithm::Sha512).should end_with("/CHECKSUM.SHA512")
    image.snapshot?.should be_false
  end

  it "builds plain, zfs and other formats" do
    R::Image.release("15.1", fs: R::Fs::Zfs, format: R::DiskFormat::Qcow2).file_name
      .should eq("FreeBSD-15.1-RELEASE-amd64-zfs.qcow2.xz")
    R::Image.release("15.1", format: R::DiskFormat::Vmdk).file_name
      .should eq("FreeBSD-15.1-RELEASE-amd64-ufs.vmdk.xz")
  end

  it "uses the mirror directory and file tag of other architectures" do
    arm = R::Image.release("15.1", arch: R::Arch::Aarch64, flavor: R::Flavor::CloudInit)
    arm.file_name.should eq("FreeBSD-15.1-RELEASE-arm64-aarch64-BASIC-CLOUDINIT-ufs.raw.xz")
    arm.url.should contain("/VM-IMAGES/15.1-RELEASE/aarch64/Latest/")
    riscv = R::Image.release("15.1", arch: R::Arch::Riscv64)
    riscv.file_name.should eq("FreeBSD-15.1-RELEASE-riscv-riscv64-ufs.raw.xz")
    riscv.url.should contain("/riscv64/Latest/")
  end

  it "puts STABLE and CURRENT under snapshots" do
    stable = R::Image.stable("15.2", flavor: R::Flavor::CloudInit)
    stable.file_name.should eq("FreeBSD-15.2-STABLE-amd64-BASIC-CLOUDINIT-ufs.raw.xz")
    stable.snapshot?.should be_true
    stable.url.should start_with("https://download.freebsd.org/snapshots/VM-IMAGES/15.2-STABLE/amd64/Latest/")
    R::Image.current("16.0").url.should contain("/snapshots/VM-IMAGES/16.0-CURRENT/")
  end

  it "keeps pre-releases under releases" do
    image = R::Image.new("15.2", "BETA1")
    image.snapshot?.should be_false
    image.url.should contain("/releases/VM-IMAGES/15.2-BETA1/")
  end

  it "supports another mirror" do
    R::Image.release("15.2", mirror: "http://mirror.test:8080/").url
      .should start_with("http://mirror.test:8080/releases/VM-IMAGES/15.2-RELEASE/")
  end

  it "parses file names back, dropping snapshot stamps" do
    image = R::Image.parse("FreeBSD-15.1-RELEASE-arm64-aarch64-BASIC-CLOUDINIT-zfs.qcow2.xz")
    image.arch.should eq(R::Arch::Aarch64)
    image.flavor.should eq(R::Flavor::CloudInit)
    image.fs.should eq(R::Fs::Zfs)
    image.format.should eq(R::DiskFormat::Qcow2)
    stamped = R::Image.parse("FreeBSD-15.2-STABLE-amd64-BASIC-CLOUDINIT-20261217-49986d608cb5-287428-ufs.raw.xz")
    stamped.file_name.should eq("FreeBSD-15.2-STABLE-amd64-BASIC-CLOUDINIT-ufs.raw.xz")
    stamped.branch.should eq("STABLE")
  end

  it "round-trips every combination through parse" do
    R::Arch.each do |arch|
      R::Flavor.each do |flavor|
        R::Fs.each do |fs|
          R::DiskFormat.each do |format|
            image = R::Image.release("15.2", arch: arch, flavor: flavor, fs: fs, format: format)
            R::Image.parse(image.file_name).file_name.should eq(image.file_name)
          end
        end
      end
    end
  end

  it "rejects invalid input" do
    expect_raises(R::ParseError) { R::Image.parse("FreeBSD-15.2-RELEASE-amd64.iso") }
    expect_raises(R::ParseError) { R::Image.release("fifteen") }
    expect_raises(R::ParseError) { R::Image.new("15.2", "release") }
  end
end
