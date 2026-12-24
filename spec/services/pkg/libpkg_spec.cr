require "../../spec_helper"
require "../../../src/freebsd/services/pkg"

# The libpkg-backed backend against the real pkg database. libpkg needs a
# lockable database, which a fresh CI VM does not have (see spec/pkg), so
# these examples only run on a provisioned host as root with
# FREEBSD_CR_PKG_SPECS=1 and skip themselves otherwise. They only read.
private PKG_SERVICE_SPECS = {{ flag?(:freebsd) }} && LibC.getuid == 0 && ENV["FREEBSD_CR_PKG_SPECS"]? == "1" && PKG_DB

describe FreeBSD::Services::Pkg::LibpkgBackend do
  it "lists the enabled repositories" do
    next unless PKG_SERVICE_SPECS
    repos = FreeBSD::Services::Pkg::LibpkgBackend.new.enabled_repositories
    repos.should be_a(Array(String))
  end

  it "reports which of the names are installed" do
    next unless PKG_SERVICE_SPECS
    backend = FreeBSD::Services::Pkg::LibpkgBackend.new
    backend.installed(["pkg", "no-such-package-xyz"]).should eq(["pkg"])
  end

  it "lists the explicitly installed packages and the repositories without a signature" do
    next unless PKG_SERVICE_SPECS
    backend = FreeBSD::Services::Pkg::LibpkgBackend.new
    backend.explicit.should contain("pkg")
    backend.unsigned_repositories.should be_a(Array(String))
  end

  it "serves ensure for an already installed package without installing anything" do
    next unless PKG_SERVICE_SPECS
    policy = FreeBSD::Services::Pkg::Policy.new(names: ["pkg"], repositories: FreeBSD::Services::Pkg::LibpkgBackend.new.enabled_repositories,
      max_packages: 1, operations: FreeBSD::Services::Pkg::Policy::ALL_OPERATIONS)
    server = FreeBSD::Services::Pkg::Server.new(policy, update: false)
    server.ensure_installed(["pkg"]).should be_empty
    server.installed(["pkg"]).should eq(["pkg"])
  end
end
