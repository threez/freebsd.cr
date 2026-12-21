require "./spec_helper"

private alias EA = FreeBSD::ExtAttr

# Root-only (CI): the system namespace, and user attributes set by root on
# a file of another owner.
describe "FreeBSD::ExtAttr (root)" do
  it "keeps system attributes apart from user ones" do
    pending!("requires root") unless EXTATTR_ROOT
    with_attr_file do |path|
      begin
        EA.set(path, :system, "crspec", "sys")
      rescue EA::NotSupportedError
        pending!("no system extended attributes on #{Dir.tempdir}")
      end
      EA.get_string(path, :system, "crspec").should eq("sys")
      EA.list(path, :system).should contain("crspec")
      EA.list(path, :user).should_not contain("crspec")
      EA.get?(path, :user, "crspec").should be_nil
      extattr_tool("getextattr", ["-q", "system", "crspec", path]).should eq("sys\n")
      EA.delete(path, :system, "crspec")
      EA.has?(path, :system, "crspec").should be_false
    end
  end

  it "reads the attributes of a file owned by someone else" do
    pending!("requires root") unless EXTATTR_ROOT
    with_attr_file do |path|
      begin
        EA.set(path, :user, "k", "v")
      rescue EA::NotSupportedError
        pending!("no extended attributes on #{Dir.tempdir}")
      end
      File.chown(path, 65534, 65534)
      EA.get_string(path, :user, "k").should eq("v")
      EA.set(path, :user, "k2", "v2")
      EA.list(path, :user).sort.should eq(["k", "k2"])
    end
  end
end
