require "../../spec_helper"
require "../../../src/freebsd/services/pkg"

private alias PPolicy = FreeBSD::Services::Pkg::Policy
private alias PApi = FreeBSD::Services::Pkg::Api

private def ppolicy(names = ["curl", "git", "py3*-requests"])
  PPolicy.new(names: names, repositories: ["FreeBSD"], max_packages: 3, operations: PPolicy::ALL_OPERATIONS)
end

describe FreeBSD::Services::Pkg::Policy do
  describe ".glob?" do
    it "matches exact names, * and ?" do
      PPolicy.glob?("curl", "curl").should be_true
      PPolicy.glob?("curl", "curly").should be_false
      PPolicy.glob?("py3*-requests", "py311-requests").should be_true
      PPolicy.glob?("py3*-requests", "py3-requests").should be_true
      PPolicy.glob?("py3*-requests", "py311-requests2").should be_false
      PPolicy.glob?("lib?", "libx").should be_true
      PPolicy.glob?("lib?", "lib").should be_false
      PPolicy.glob?("*", "anything").should be_true
      PPolicy.glob?("a*b*c", "aXXbYYc").should be_true
      PPolicy.glob?("a*b*c", "aXXbYY").should be_false
      PPolicy.glob?("", "").should be_true
      PPolicy.glob?("", "x").should be_false
    end
  end

  describe "a default policy" do
    it "allows nothing" do
      policy = PPolicy.new
      PPolicy::Op.each do |op|
        expect_raises(PApi::Denied) { policy.allow!(op) }
      end
      policy.name_allowed?("curl").should be_false
      expect_raises(PApi::LimitExceeded) { policy.names!(["curl"]) }
      expect_raises(PApi::Denied) { policy.repositories!(["FreeBSD"]) }
    end

    it "needs enabled operations even with names" do
      policy = PPolicy.new(names: ["curl"], max_packages: 1)
      expect_raises(PApi::Denied) { policy.allow!(PPolicy::Op::Ensure) }.reason.should eq("operation")
    end
  end

  describe "#names!" do
    it "accepts allowed names, drops duplicates, keeps the order" do
      ppolicy.names!(["git", "curl", "git"]).should eq(["git", "curl"])
      ppolicy.names!(["py311-requests"]).should eq(["py311-requests"])
    end

    it "refuses names that are not on the list" do
      expect_raises(PApi::Denied) { ppolicy.names!(["curl", "wget"]) }.reason.should eq("name")
      expect_raises(PApi::Denied) { ppolicy.names!(["py311-requests2"]) }
    end

    it "refuses invalid names before the list is consulted" do
      ["-curl", ".curl", "cur l", "curl;id", "cu/rl", "curl@x", "../curl", "cu*", "cu?rl", "cu\0rl", "curl\r", "a" * 300, "ｃurl"].each do |bad|
        policy = ppolicy(["*"])
        expect_raises(PApi::Invalid) { policy.names!([bad]) }.reason.should eq("name")
      end
    end

    it "refuses empty requests and too many packages" do
      expect_raises(PApi::Invalid) { ppolicy.names!([] of String) }.reason.should eq("no packages")
      expect_raises(PApi::Invalid) { ppolicy.names!([""]) }
      expect_raises(PApi::LimitExceeded) { ppolicy.names!(["curl", "git", "curl", "git"]) }.limit.should eq("packages")
      ppolicy.names!(["curl", "git", "curl"]).size.should eq(2) # 3 names are within the limit
    end

    it "an allow-list of * allows every valid name" do
      ppolicy(["*"]).names!(["anything-1.2_3+x"]).should eq(["anything-1.2_3+x"])
    end
  end

  describe "#repositories!" do
    it "needs every enabled repository on the list" do
      policy = ppolicy
      policy.repositories!(["FreeBSD"])
      policy.repositories!([] of String)
      expect_raises(PApi::Denied) { policy.repositories!(["FreeBSD", "evil"]) }.reason.should eq("repository")
    end
  end

  describe "signatures" do
    it "refuses an enabled repository without a signature unless it is listed" do
      policy = FreeBSD::Services::Pkg::Policy.new(unsigned_repositories: ["pkgbase"])
      policy.signatures!(["pkgbase"])
      policy.signatures!([] of String)
      expect_raises(FreeBSD::Services::Pkg::Api::Denied) { policy.signatures!(["other"]) }.reason.should eq("signature")
      expect_raises(FreeBSD::Services::Pkg::Api::Denied) { FreeBSD::Services::Pkg::Policy.new.signatures!(["pkgbase"]) }
    end
  end

  describe "#url!" do
    policy = FreeBSD::Services::Pkg::Policy.new(url_prefixes: ["https://pkg.example.org/repo/"])
    digest = "ab" * 32

    it "accepts a clean URL below a prefix and lower-cases the digest" do
      policy.url!("https://pkg.example.org/repo/a/b-1.0.pkg", digest.upcase).should eq(digest)
    end

    it "refuses everything else" do
      [
        "http://pkg.example.org/repo/a.pkg",           # not https
        "https://pkg.example.org/other/a.pkg",         # outside the prefix
        "https://pkg.example.org/repo/",               # the prefix itself
        "https://pkg.example.org.evil.net/repo/a.pkg", # prefix lookalike host
        "https://u:p@pkg.example.org/repo/a.pkg",      # user info
        "https://pkg.example.org/repo/../x/a.pkg",     # dot segment
        "https://pkg.example.org/repo/a.pkg?x=1",      # query
        "https://pkg.example.org/repo/a%2e%2e.pkg",    # escape
        "https://pkg.example.org/repo/a b.pkg",        # space
        "https://pkg.example.org/repo/" + "a" * 3000,  # too long
      ].each do |url|
        expect_raises(FreeBSD::Services::Pkg::Api::Denied) { policy.url!(url, digest) }.reason.should eq("url")
      end
      expect_raises(FreeBSD::Services::Pkg::Api::Denied) { policy.url!("https://pkg.example.org/repo/a.pkg", "xyz") }.reason.should eq("sha256")
    end

    it "refuses every URL without prefixes" do
      expect_raises(FreeBSD::Services::Pkg::Api::Denied) { FreeBSD::Services::Pkg::Policy.new.url!("https://pkg.example.org/a.pkg", digest) }
    end

    it "rejects bad prefixes and limits" do
      expect_raises(ArgumentError) { FreeBSD::Services::Pkg::Policy.new(url_prefixes: ["http://pkg.example.org/"]) }
      expect_raises(ArgumentError) { FreeBSD::Services::Pkg::Policy.new(url_prefixes: ["https://pkg.example.org/repo"]) }
      expect_raises(ArgumentError) { FreeBSD::Services::Pkg::Policy.new(max_url_bytes: 0) }
    end
  end

  describe "configuration" do
    it "rejects bad patterns, repositories and limits" do
      expect_raises(ArgumentError) { PPolicy.new(names: ["-x"]) }
      expect_raises(ArgumentError) { PPolicy.new(names: ["a b"]) }
      expect_raises(ArgumentError) { PPolicy.new(names: ["a/b"]) }
      expect_raises(ArgumentError) { PPolicy.new(repositories: ["a/b"]) }
      expect_raises(ArgumentError) { PPolicy.new(max_packages: -1) }
    end
  end

  describe FreeBSD::Services::Pkg::Target do
    it "defaults to the host" do
      FreeBSD::Services::Pkg::Target.new.set?.should be_false
    end

    it "accepts a jail name or a clean absolute chroot path" do
      FreeBSD::Services::Pkg::Target.new(jail: "web-1").set?.should be_true
      FreeBSD::Services::Pkg::Target.new(chroot: "/jails/base").chroot.should eq("/jails/base")
    end

    it "rejects both at once and bad values" do
      expect_raises(ArgumentError) { FreeBSD::Services::Pkg::Target.new(jail: "a", chroot: "/b") }
      ["", "a b", "a:b", "a/b", "-a", "a\0"].each do |jail|
        expect_raises(ArgumentError) { FreeBSD::Services::Pkg::Target.new(jail: jail) }
      end
      ["", "/", "rel/path", "/a/../b", "/a//b", "/a/./b", "/a/", "/a\0b"].each do |path|
        expect_raises(ArgumentError) { FreeBSD::Services::Pkg::Target.new(chroot: path) }
      end
    end
  end
end
