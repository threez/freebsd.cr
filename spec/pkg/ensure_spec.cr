require "../spec_helper"

# Pure logic only: needs no libpkg state, runs anywhere (including CI).
describe FreeBSD::Pkg::Ensure do
  describe ".missing" do
    it "returns names not installed, in order" do
      FreeBSD::Pkg::Ensure.missing(%w[curl git vim], %w[git]).should eq(%w[curl vim])
    end

    it "is empty when everything is installed" do
      FreeBSD::Pkg::Ensure.missing(%w[git], %w[git curl]).should be_empty
    end

    it "drops duplicates and blank names" do
      FreeBSD::Pkg::Ensure.missing(["git", " ", "git", ""], [] of String).should eq(%w[git])
    end
  end

  describe ".bootstrap_needed?" do
    it "is true when only the stub exists" do
      stub = File.tempname("pkgstub")
      File.write(stub, "")
      begin
        FreeBSD::Pkg::Ensure.bootstrap_needed?("/nonexistent/pkg", stub).should be_true
      ensure
        File.delete(stub)
      end
    end

    it "is false when the real binary is present" do
      FreeBSD::Pkg::Ensure.bootstrap_needed?("/bin/sh", "/bin/sh").should be_false
    end

    it "is false when neither exists" do
      FreeBSD::Pkg::Ensure.bootstrap_needed?("/nonexistent/a", "/nonexistent/b").should be_false
    end
  end
end
