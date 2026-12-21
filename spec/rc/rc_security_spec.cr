require "./spec_helper"

private alias SecConf = FreeBSD::RC::Conf

private def with_rc_outside(&)
  dir = File.tempname("crrcout")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

describe "FreeBSD::RC security controls" do
  describe "file: paths (CORE-5)" do
    it "refuses '..' and NUL in file: with and without root:" do
      with_rc_root do |root|
        expect_raises(FreeBSD::RC::InvalidNameError) { SecConf.set("a", "b", file: "../../etc/master.passwd", root: root) }
        expect_raises(FreeBSD::RC::InvalidNameError) { SecConf.set("a", "b", file: "/etc/../../x", root: root) }
        expect_raises(FreeBSD::RC::InvalidNameError) { SecConf.get("a", file: "/etc/../x", root: root) }
        expect_raises(FreeBSD::RC::InvalidNameError) { SecConf.delete("a", file: "etc/../x", root: root) }
        expect_raises(FreeBSD::RC::InvalidNameError) { SecConf.set("a", "b", file: "/tmp/../etc/rc.conf") }
        expect_raises(FreeBSD::RC::InvalidNameError) { SecConf.set("a", "b", file: "/etc/rc.conf\0.x", root: root) }
        Dir.children(root).should be_empty
      end
    end
  end

  describe "symlinks below root: (CORE-2, CORE-4)" do
    it "does not write through a symlinked etc directory" do
      with_rc_root do |root|
        with_rc_outside do |outside|
          File.symlink(outside, File.join(root, "etc"))
          expect_raises(FreeBSD::SafeFS::SymlinkError) { SecConf.set("sshd_enable", "YES", root: root) }
          Dir.children(outside).should be_empty
        end
      end
    end

    it "does not write through a symlinked rc.conf.d" do
      with_rc_root do |root|
        with_rc_outside do |outside|
          Dir.mkdir_p(File.join(root, "etc"))
          File.symlink(outside, File.join(root, "etc/rc.conf.d"))
          expect_raises(FreeBSD::SafeFS::SymlinkError) { SecConf.set("unbound_flags", "-v", root: root, service: "unbound") }
          Dir.children(outside).should be_empty
        end
      end
    end

    it "neither reads nor replaces a symlinked rc.conf" do
      with_rc_root do |root|
        with_rc_outside do |outside|
          File.write(File.join(outside, "target"), "sshd_enable=\"NO\"\n")
          Dir.mkdir_p(File.join(root, "etc"))
          File.symlink(File.join(outside, "target"), File.join(root, "etc/rc.conf"))
          expect_raises(FreeBSD::SafeFS::SymlinkError) { SecConf.set("sshd_enable", "YES", root: root) }
          expect_raises(FreeBSD::SafeFS::SymlinkError) { SecConf.get("sshd_enable", root: root) }
          expect_raises(FreeBSD::SafeFS::SymlinkError) { SecConf.lookup("sshd_enable", root: root) }
          File.read(File.join(outside, "target")).should eq("sshd_enable=\"NO\"\n")
          File.symlink?(File.join(root, "etc/rc.conf")).should be_true
        end
      end
    end

    it "does not read a symlinked rc.conf.d entry" do
      with_rc_root do |root|
        with_rc_outside do |outside|
          File.write(File.join(outside, "secret"), "unbound_enable=\"YES\"\n")
          put(root, "/etc/rc.conf.d/unbound/50", "")
          File.delete(File.join(root, "etc/rc.conf.d/unbound/50"))
          File.symlink(File.join(outside, "secret"), File.join(root, "etc/rc.conf.d/unbound/50"))
          expect_raises(FreeBSD::SafeFS::SymlinkError) { SecConf.lookup("unbound_enable", root: root, service: "unbound") }
        end
      end
    end

    it "reads and writes normally below a plain root" do
      with_rc_root do |root|
        SecConf.set("sshd_enable", "YES", root: root).should be_true
        SecConf.set("sshd_enable", "YES", root: root).should be_false
        SecConf.get("sshd_enable", root: root).should eq("YES")
        SecConf.set("unbound_flags", "-v", root: root, service: "unbound").should be_true
        File.read(File.join(root, "etc/rc.conf.d/unbound")).should eq("unbound_flags=\"-v\"\n")
        put(root, "/etc/rc.conf.d/web/10", "web_enable=\"YES\"\n")
        SecConf.lookup("web_enable", root: root, service: "web").should eq("YES")
        SecConf.enabled?("sshd", root: root).should be_true
        SecConf.delete("sshd_enable", root: root).should be_true
        SecConf.get("sshd_enable", root: root).should be_nil
      end
    end

    it "keeps a symlinked host file as a link and updates its target" do
      with_rc_root do |dir|
        File.write(File.join(dir, "real.conf"), "a=\"1\"\n")
        File.symlink(File.join(dir, "real.conf"), File.join(dir, "link.conf"))
        SecConf.set("a", "2", file: File.join(dir, "link.conf")).should be_true
        File.symlink?(File.join(dir, "link.conf")).should be_true
        File.read(File.join(dir, "real.conf")).should eq("a=\"2\"\n")
        SecConf.get("a", file: File.join(dir, "link.conf")).should eq("2")
      end
    end
  end

  describe "size limits (CORE-6)" do
    it "refuses to read an rc.conf above the limit" do
      with_rc_root do |root|
        put(root, "/etc/rc.conf", "# " + "x" * (SecConf::MAX_FILE + 10) + "\n")
        expect_raises(FreeBSD::SafeFS::TooLargeError) { SecConf.get("a", root: root) }
      end
    end

    it "does not read a symlinked or oversized rc script to decide enablement" do
      with_rc_root do |root|
        with_rc_outside do |outside|
          File.write(File.join(outside, "script"), "# PROVIDE: x\nname=\"x\"\nrcvar=\"x_enable\"\n")
          Dir.mkdir_p(File.join(root, "etc/rc.d"))
          File.symlink(File.join(outside, "script"), File.join(root, "etc/rc.d/x"))
          expect_raises(FreeBSD::SafeFS::SymlinkError) { FreeBSD::RC::Service.new("x", root: root).enabled? }
        end
        put(root, "/etc/rc.d/big", "# " + "x" * (FreeBSD::RC::Service::MAX_SCRIPT + 10) + "\n")
        expect_raises(FreeBSD::SafeFS::TooLargeError) { FreeBSD::RC::Service.new("big", root: root).enabled? }
      end
    end

    it "refuses to run the script of a non-host root without trusted_root" do
      with_rc_root do |root|
        with_rc_outside do |outside|
          marker = File.join(outside, "ran")
          put(root, "/etc/rc.d/evil", "#!/bin/sh\necho x > #{marker}\n")
          File.chmod(File.join(root, "etc/rc.d/evil"), 0o755)
          service = FreeBSD::RC::Service.new("evil", root: root)
          service.trusted_root?.should be_false
          error = expect_raises(FreeBSD::RC::UntrustedRootError) { service.start }
          error.service.should eq("evil")
          error.root.should eq(root)
          expect_raises(FreeBSD::RC::UntrustedRootError) { service.running? }
          expect_raises(FreeBSD::RC::UntrustedRootError) { service.execute("rcvar") }
          File.exists?(marker).should be_false
          # reading is not affected
          service.exists?.should be_true
          service.enabled?.should be_true
        end
      end
    end

    it "accepts trusted_root: true" do
      with_rc_root do |root|
        put(root, "/etc/rc.d/x", "#!/bin/sh\n")
        FreeBSD::RC::Service.new("x", root: root, trusted_root: true).trusted_root?.should be_true
      end
    end
  end
end
