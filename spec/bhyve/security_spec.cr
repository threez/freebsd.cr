require "./spec_helper"

private alias B = FreeBSD::Bhyve

describe "FreeBSD::Bhyve VM names (JAIL-9)" do
  it "refuses a name that would be read as an option" do
    ["-o", "-S", "-h", "--help", "-"].each do |name|
      B::VM.valid_name?(name).should be_false
      expect_raises(B::InvalidError, /invalid VM name/) { B.spec(name) { } }
    end
  end

  it "still accepts ordinary names" do
    ["web", "a-b", "vm_1", "x.y", "1"].each { |name| B::VM.valid_name?(name).should be_true }
    B.spec("web-1") { }.to_args.last.should eq("web-1")
  end
end

describe "FreeBSD::Bhyve secrets (JAIL-7)" do
  it "keeps the VNC password out of the arguments when a secrets file is used" do
    spec = B.spec("vnc") { framebuffer password: "s3cret-pw" }
    spec.secrets?.should be_true
    spec.to_args.join(" ").should contain("s3cret-pw") # the plain form still has it
    args = spec.to_args("/run/secrets.conf")
    args.join(" ").should_not contain("s3cret-pw")
    args.first(2).should eq(["-k", "/run/secrets.conf"])
    args.last.should eq("vnc")
    # Everything else is still there.
    args.should contain("pci.0.1.0.device=fbuf")
    spec.secrets_config.should eq("pci.0.1.0.password=s3cret-pw\n")
  end

  it "has no secrets without a password" do
    spec = B.spec("plain") { framebuffer }
    spec.secrets?.should be_false
    spec.secrets_config.should be_nil
    spec.to_args.should eq(spec.to_args(nil))
    spec.to_args.should_not contain("-k")
  end

  it "refuses a password that would add lines to the secrets file" do
    ["a\nb", "a\rb", "a\0b"].each do |password|
      expect_raises(B::InvalidError, /newlines or NUL/) { B.spec("vnc") { framebuffer password: password } }
    end
  end

  it "writes the secrets to a private file that exists only during the block" do
    spec = B.spec("vnc") { framebuffer password: "s3cret-pw" }
    seen = nil
    seen_dir = nil
    B::Guest.with_secrets_file(spec) do |path|
      path.should_not be_nil
      file = path.not_nil!
      seen = file
      seen_dir = File.dirname(file)
      (File.info(file).permissions.value & 0o777).should eq(0o600)
      (File.info(File.dirname(file)).permissions.value & 0o777).should eq(0o700)
      File.read(file).should eq("pci.0.1.0.password=s3cret-pw\n")
    end
    File.exists?(seen.not_nil!).should be_false
    Dir.exists?(seen_dir.not_nil!).should be_false
    B::Guest.with_secrets_file(B.spec("none") { }) { |path| path.should be_nil }
  end

  it "removes the secrets file when the block raises" do
    spec = B.spec("vnc") { framebuffer password: "s3cret-pw" }
    seen = nil
    expect_raises(Exception, "boom") do
      B::Guest.with_secrets_file(spec) do |path|
        seen = path
        raise "boom"
      end
    end
    File.exists?(seen.not_nil!).should be_false
  end
end

describe "FreeBSD::Bhyve error output (JAIL-8)" do
  it "keeps only the end of what bhyve wrote" do
    sink = IO::Memory.new
    source = IO::Memory.new("a" * 100_000 + "THE END")
    B::Guest.copy_tail(source, sink, 1000)
    sink.bytesize.should be <= 1000 + 4096
    sink.to_s.should end_with("THE END")
  end

  it "keeps everything below the limit" do
    sink = IO::Memory.new
    B::Guest.copy_tail(IO::Memory.new("short"), sink, 1000)
    sink.to_s.should eq("short")
  end

  it "trims to the limit after the last chunk" do
    sink = IO::Memory.new
    B::Guest.copy_tail(IO::Memory.new("x" * 5000), sink, 100)
    sink.bytesize.should be <= 100
    sink.to_s.should eq("x" * sink.bytesize)
  end
end
