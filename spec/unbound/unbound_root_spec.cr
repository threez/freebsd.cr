require "./spec_helper"

private alias U = FreeBSD::Unbound

# Root-only (CI/VM): talks to the real local_unbound over its control
# socket. Self-skips unless root and local_unbound is running (start it
# with `service local_unbound onestart`; it provides
# /var/run/local_unbound.ctl).
describe "FreeBSD::Unbound::Control (local_unbound, root)" do
  it "adds, lists and removes local data and matches local-unbound-control" do
    pending!("requires root") unless UNBOUND_ROOT
    pending!("local_unbound is not running") unless File.exists?(U::Control::DEFAULT_SOCKET)
    control = U::Control.new
    control.status.running?.should be_true

    name = "crunbound-spec.invalid"
    zone = U::Zone.new(name, U::ZoneType::Static)
    zone << U::Record.a("web.#{name}", "192.0.2.5")
    zone << U::Record.aaaa("web.#{name}", "2001:db8::5")
    zone << U::Record.ptr_for("192.0.2.5", "web.#{name}")
    begin
      zone.apply(control)
      control.list_local_zones.map(&.first).should contain("#{name}.")
      control.list_local_data.should contain(U::Record.a("web.#{name}", "192.0.2.5"))
      cross = IO::Memory.new
      Process.run("/usr/sbin/local-unbound-control", ["list_local_data"], output: cross)
      cross.to_s.should contain("web.#{name}.")
      control.local_data_remove("web.#{name}")
      control.list_local_data.map(&.name).should_not contain("web.#{name}.")
    ensure
      zone.unapply(control)
    end
    control.list_local_zones.map(&.first).should_not contain("#{name}.")
  end

  it "reports server errors" do
    pending!("requires root") unless UNBOUND_ROOT
    pending!("local_unbound is not running") unless File.exists?(U::Control::DEFAULT_SOCKET)
    expect_raises(U::CommandError) { U::Control.new.command("no_such_command") }
  end

  it "persists a configuration the checker accepts" do
    pending!("requires root") unless UNBOUND_ROOT
    checkconf = "/usr/sbin/local-unbound-checkconf"
    pending!("no local-unbound-checkconf") unless File.exists?(checkconf)
    dir = File.tempname("crunbound_check")
    Dir.mkdir_p(dir)
    begin
      zone = U::Zone.new("crunbound-spec.invalid")
      zone << U::Record.a("web.crunbound-spec.invalid", "192.0.2.5") << U::Record.txt("web.crunbound-spec.invalid", %(it's "q"))
      config = U::Config.new.interface("127.0.0.1").access_control("127.0.0.0/8", "allow")
      config << zone << U::ForwardZone.new("fwd.invalid", ["192.0.2.53"]) << U::StubZone.new("stub.invalid", ["192.0.2.54"])
      path = File.join(dir, "unbound.conf")
      config.write(path)
      output = IO::Memory.new
      status = Process.run(checkconf, [path], output: output, error: output)
      status.success?.should be_true, output.to_s
    ensure
      FileUtils.rm_rf(dir)
    end
  end
end
