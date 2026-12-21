require "./spec_helper"

# Root-only (CI): runs real rc scripts. onestatus works whether or not the
# service is enabled and does not change anything.
describe "FreeBSD::RC::Service (root)" do
  it "queries a real service" do
    pending!("requires root on FreeBSD") unless RC_ROOT
    pending!("no cron rc script") unless File.exists?("/etc/rc.d/cron")
    cron = FreeBSD::RC::Service.new("cron")
    cron.exists?.should be_true
    cron.script.should eq("/etc/rc.d/cron")
    cron.enabled?.should eq(FreeBSD::RC::Conf.truthy?(FreeBSD::RC::Conf.lookup("cron_enable", service: "cron")))

    status = cron.execute("onestatus")
    [0, 1].should contain(status.exit_status)
    cron.running?.should eq(status.success?)
    status.output.should_not be_empty
    cron.onestatus.output.should eq(status.output) if status.success?
  end

  it "raises a typed error with exit status and output" do
    pending!("requires root on FreeBSD") unless RC_ROOT
    pending!("no syslogd rc script") unless File.exists?("/etc/rc.d/syslogd")
    error = expect_raises(FreeBSD::RC::CommandError) do
      FreeBSD::RC::Service.new("syslogd").run!("nosuchaction")
    end
    error.exit_status.should_not eq(0)
    error.action.should eq("nosuchaction")
    error.output.should_not be_empty
  end

  it "runs a script under a chroot prefix" do
    pending!("requires root on FreeBSD") unless RC_ROOT
    with_rc_root do |root|
      # /rescue/sh is statically linked, so the chroot needs nothing else.
      pending!("no /rescue/sh") unless File.exists?("/rescue/sh")
      FileUtils.mkdir_p("#{root}/rescue")
      FileUtils.cp("/rescue/sh", "#{root}/rescue/sh")
      put(root, "/etc/rc.d/probe", "#!/rescue/sh\necho \"arg=$1\"\n[ \"$1\" = onestatus ] && exit 1\nexit 0\n")
      File.chmod("#{root}/etc/rc.d/probe", 0o755)
      service = FreeBSD::RC::Service.new("probe", root: root, trusted_root: true)
      service.running?.should be_false
      service.start.output.should eq("arg=start\n")
      service.restart(force: true).output.should eq("arg=onerestart\n")
    end
  end
end
