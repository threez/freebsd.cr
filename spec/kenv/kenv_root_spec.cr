require "./spec_helper"

private alias K = FreeBSD::Kenv

# Root-only (CI): sets, reads and removes a variable no one uses.
describe "FreeBSD::Kenv (root)" do
  it "sets, gets, dumps and unsets a variable" do
    pending!("requires root") unless KENV_ROOT
    name = "freebsd_cr.test.kenv"
    K.unset(name) if K.has?(name)
    begin
      K.set(name, "hello world")
      K.get(name).should eq("hello world")
      K[name]?.should eq("hello world")
      K.all[name].should eq("hello world")
      kenv_cmd[name].should eq("hello world")
      K.set(name, "")
      K.get(name).should eq("")
      K.set(name, "v" * 128)
      K.get(name).bytesize.should eq(128)
      K.set(name, "2")
      K.get(name).should eq("2")
    ensure
      K.unset(name) if K.has?(name)
    end
    K.has?(name).should be_false
    expect_raises(K::NotFoundError) { K.unset(name) }
  end
end
