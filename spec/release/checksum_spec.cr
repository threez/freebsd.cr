require "./spec_helper"

private alias R = FreeBSD::Release

CHECKSUM_SAMPLE = [
  "SHA256 (FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2.xz) = e4ca4db889f8559c9b9dfcacc70405c038476f4b6d41649b152d3809a2ed9e1f",
  "SHA256 (FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz) = 926733d965078b5d635931eccc34022f74f803d35b79c05ccc2ec8a7f0ebcca2",
  "",
  "SHA256 (FreeBSD-15.2-STABLE-amd64-BASIC-CLOUDINIT-20261217-49986d608cb5-287428-ufs.raw.xz) = b8f6b05dffc158ca9b8b0affb14f71944dcc0b7c5eba7514897c84b4befc601b",
].join('\n')

describe FreeBSD::Release::Checksums do
  it "parses BSD-style lines" do
    sums = R::Checksums.parse(CHECKSUM_SAMPLE)
    sums.size.should eq(3)
    sums.algorithm.should eq(R::Algorithm::Sha256)
    sums["FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz"].hex
      .should eq("926733d965078b5d635931eccc34022f74f803d35b79c05ccc2ec8a7f0ebcca2")
    sums["FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.raw.xz"].algorithm.should eq(R::Algorithm::Sha256)
  end

  it "finds snapshot files listed with a build stamp" do
    sums = R::Checksums.parse(CHECKSUM_SAMPLE)
    sums["FreeBSD-15.2-STABLE-amd64-BASIC-CLOUDINIT-ufs.raw.xz"].hex.should start_with("b8f6b05d")
    sums["FreeBSD-15.2-STABLE-amd64-BASIC-CLOUDINIT-20261217-49986d608cb5-287428-ufs.raw.xz"].hex.should start_with("b8f6b05d")
  end

  it "raises for a missing file" do
    expect_raises(R::ChecksumNotFoundError) { R::Checksums.parse(CHECKSUM_SAMPLE)["nope.raw.xz"] }
    R::Checksums.parse(CHECKSUM_SAMPLE)["nope.raw.xz"]?.should be_nil
  end

  it "parses SHA512 and the GNU form, and lower-cases hex" do
    hex = "AB" * 64
    sums = R::Checksums.parse("SHA512 (a.xz) = #{hex}\n#{"cd" * 32}  b.xz\n#{"EF" * 32} *c.xz\n")
    sums["a.xz"].algorithm.should eq(R::Algorithm::Sha512)
    sums["a.xz"].hex.should eq(hex.downcase)
    sums["b.xz"].algorithm.should eq(R::Algorithm::Sha256)
    sums["c.xz"].hex.should eq("ef" * 32)
  end

  it "skips junk lines and rejects input without checksums" do
    R::Checksums.parse("-----BEGIN PGP-----\nSHA256 (x) = #{"0" * 64}\ngarbage\n").size.should eq(1)
    expect_raises(R::ParseError) { R::Checksums.parse("") }
    expect_raises(R::ParseError) { R::Checksums.parse("SHA256 (x) = 1234\n") }
  end
end

describe FreeBSD::Release::Checksum do
  it "hashes streams and files like sha256(1)" do
    data = "abc"
    R::Checksum.of(IO::Memory.new(data)).hex
      .should eq("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    R::Checksum.of(IO::Memory.new(data), R::Algorithm::Sha512).hex
      .should eq("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
  end

  it "verifies large data in blocks and reports progress" do
    data = Bytes.new(1_000_000) { |i| (i % 253).to_u8 }
    expected = R::Checksum.of(IO::Memory.new(data))
    steps = [] of Int64
    expected.verify(IO::Memory.new(data)) { |done| steps << done }.should be_true
    steps.last.should eq(1_000_000)
    steps.size.should be > 1
    expected.verify(IO::Memory.new(data[0, 999_999])).should be_false
  end

  it "verifies files and raises on mismatch" do
    with_tmpdir do |dir|
      path = File.join(dir, "image.raw.xz")
      File.write(path, "payload")
      good = R::Checksum.of_file(path)
      good.verify_file!(path)
      bad = R::Checksum.new(R::Algorithm::Sha256, "0" * 64)
      error = expect_raises(R::ChecksumMismatchError) { bad.verify_file!(path) }
      error.file_name.should eq("image.raw.xz")
      error.actual.should eq(good.hex)
    end
  end

  it "agrees with openssl dgst" do
    with_tmpdir do |dir|
      path = File.join(dir, "f")
      File.write(path, "x" * 12345)
      output = IO::Memory.new
      Process.run("/usr/bin/openssl", ["dgst", "-sha256", "-r", path], output: output)
      R::Checksum.of_file(path).hex.should eq(output.to_s.split.first)
    end
  end
end
