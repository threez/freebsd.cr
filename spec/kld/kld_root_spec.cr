require "./spec_helper"

private alias K = FreeBSD::Kld

# Root-only (CI): loads and unloads if_disc, the discard interface, which
# nothing else uses.
describe "FreeBSD::Kld (root)" do
  it "loads, inspects and unloads a module" do
    pending!("requires root") unless KLD_ROOT
    pending!("if_disc is built in or loaded") if K.loaded?("if_disc")
    pending!("no if_disc.ko") unless File.exists?("/boot/kernel/if_disc.ko")
    file = K.load("if_disc")
    begin
      file.name.should eq("if_disc.ko")
      file.path.should eq("/boot/kernel/if_disc.ko")
      file.refs.should eq(1)
      file.size.should be > 0
      K.find("if_disc").should eq(file)
      K.loaded?("if_disc").should be_true
      file.modules.map(&.name).should contain("if_disc")
      K.module("if_disc").file_id.should eq(file.id)
      kldstat_cmd(["-n", "if_disc"]).should contain("if_disc.ko")
      expect_raises(K::AlreadyLoadedError) { K.load("if_disc") }
      K.ensure_loaded("if_disc").should be_false
    ensure
      file.unload
    end
    K.loaded?("if_disc").should be_false
    K.find?("if_disc").should be_nil
    expect_raises(K::NotFoundError) { K.unload("if_disc") }

    K.ensure_loaded("/boot/kernel/if_disc.ko", path: true).should be_true
    K.find("if_disc").path.should eq("/boot/kernel/if_disc.ko")
    K.unload("if_disc.ko")
    K.loaded?("if_disc").should be_false
  end

  it "reports missing files and files in use" do
    pending!("requires root") unless KLD_ROOT
    expect_raises(K::NotFoundError) { K.load("no_such_module_xyz") }
    expect_raises(K::InvalidError, /not a loadable kernel module/) { K.load("/etc/rc.conf", path: true) }
    # The kernel itself is never unloaded.
    expect_raises(K::Error) { K.unload("kernel") }
  end
end
