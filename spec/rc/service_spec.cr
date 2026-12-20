require "./spec_helper"

describe FreeBSD::RC::Service do
  it "finds scripts in /etc/rc.d and the local_startup directories under a root" do
    with_rc_root do |root|
      put(root, "/etc/rc.d/sshd", "#!/bin/sh\n# PROVIDE: sshd\nname=\"sshd\"\nrcvar=\"sshd_enable\"\n")
      put(root, "/usr/local/etc/rc.d/myapp", "#!/bin/sh\nname=\"myapp\"\nrcvar=\"myapp_enable\"\n")
      FreeBSD::RC::Service.new("sshd", root: root).script.should eq("/etc/rc.d/sshd")
      FreeBSD::RC::Service.new("myapp", root: root).script.should eq("/usr/local/etc/rc.d/myapp")
      FreeBSD::RC::Service.new("myapp", root: root).exists?.should be_true
      FreeBSD::RC::Service.new("ghost", root: root).exists?.should be_false
    end
  end

  it "uses local_startup from the root's defaults" do
    with_rc_root do |root|
      put(root, "/etc/defaults/rc.conf", %(local_startup="/opt/rc.d /usr/local/etc/rc.d"\n))
      put(root, "/opt/rc.d/thing", "#!/bin/sh\n")
      FreeBSD::RC::Service.new("thing", root: root).script.should eq("/opt/rc.d/thing")
    end
  end

  it "reads enabled? from rc.conf and rc.conf.d without running the script" do
    with_rc_root do |root|
      put(root, "/etc/rc.d/sshd", "#!/bin/sh\nname=\"sshd\"\nrcvar=\"sshd_enable\"\n")
      put(root, "/usr/local/etc/rc.d/my-app", "#!/bin/sh\nname=\"my_app\"\nrcvar=`set_rcvar`\n")
      put(root, "/usr/local/etc/rc.d/other", "#!/bin/sh\nname=other\nrcvar=$(set_rcvar other_on YES)\n")
      put(root, "/etc/rc.d/NETWORKING", "#!/bin/sh\n# no rcvar\n")
      put(root, "/etc/defaults/rc.conf", %(sshd_enable="NO"\n))
      sshd = FreeBSD::RC::Service.new("sshd", root: root)
      sshd.enabled?.should be_false
      FreeBSD::RC::Conf.set("sshd_enable", "YES", root: root)
      sshd.enabled?.should be_true

      app = FreeBSD::RC::Service.new("my-app", root: root)
      app.enabled?.should be_false
      FreeBSD::RC::Conf.set("my_app_enable", "YES", root: root, service: "my_app")
      app.enabled?.should be_true

      other = FreeBSD::RC::Service.new("other", root: root)
      other.enabled?.should be_false
      FreeBSD::RC::Conf.set("other_on", "YES", root: root)
      other.enabled?.should be_true

      FreeBSD::RC::Service.new("NETWORKING", root: root).enabled?.should be_true
    end
  end

  it "raises NotFoundError for a missing script" do
    with_rc_root do |root|
      service = FreeBSD::RC::Service.new("ghost", root: root)
      expect_raises(FreeBSD::RC::NotFoundError) { service.enabled? }
      expect_raises(FreeBSD::RC::NotFoundError) { service.running? }
      expect_raises(FreeBSD::RC::NotFoundError) { service.start }
    end
  end

  it "rejects bad service and action names" do
    expect_raises(FreeBSD::RC::InvalidNameError) { FreeBSD::RC::Service.new("../etc/passwd") }
    expect_raises(FreeBSD::RC::InvalidNameError) { FreeBSD::RC::Service.new("") }
    with_rc_root do |root|
      put(root, "/etc/rc.d/x", "#!/bin/sh\n")
      expect_raises(FreeBSD::RC::InvalidNameError) { FreeBSD::RC::Service.new("x", root: root).execute("start; id") }
    end
  end

  it "describes failures" do
    error = FreeBSD::RC::CommandError.new("cron", "start", 3, "boom\n")
    error.exit_status.should eq(3)
    error.output.should eq("boom\n")
    error.action.should eq("start")
    error.service.should eq("cron")
    error.message.should eq("service cron start exited with status 3: boom")
  end
end
