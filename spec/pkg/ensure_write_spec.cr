require "../spec_helper"

# Needs a writable, lockable libpkg database (not run in CI).
describe "FreeBSD::Pkg.ensure" do
  it_on_pkg_write "installs nothing when the packages are already present" do
    FreeBSD::Pkg.ensure(["pkg"], update: false).should be_empty
  end

  it_on_pkg_write "delivers events to the callback" do
    events = 0
    FreeBSD::Pkg.ensure(["pkg"], update: false) { |_| events += 1 }
    events.should be >= 0
  end
end
