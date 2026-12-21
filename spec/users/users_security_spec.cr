require "./spec_helper"

private alias SecU = FreeBSD::Users

lib LibUsersSecuritySpec
  fun getgid : UInt32
  fun getuid : UInt32
end

# Runs unprivileged: the new user gets the caller's own uid and gid, so the
# ownership of a home needs no root. Attacks are planted inside a throw-away
# root; the "outside" directory plays the host.
private def sec_ids : {UInt32, UInt32}
  uid = LibUsersSecuritySpec.getuid
  gid = LibUsersSecuritySpec.getgid
  # as root the process ids are 0: that is the real root account, use free ones
  uid == 0 ? {4242_u32, 4242_u32} : {uid, gid}
end

private def with_outside(&)
  dir = File.tempname("crusersout")
  Dir.mkdir_p(dir)
  begin
    yield dir
  ensure
    FileUtils.rm_rf(dir)
  end
end

{% if flag?(:freebsd) %}
  describe "FreeBSD::Users security controls" do
    describe "names and homes (CORE-1)" do
      it "refuses user and group names made only of dots" do
        with_users_root do |db, _|
          expect_raises(SecU::InvalidError) { db.add_user("..") }
          expect_raises(SecU::InvalidError) { db.add_user(".") }
          expect_raises(SecU::InvalidError) { db.add_group("..") }
          db.add_user(".hidden", uid: 4000, create_group: false, gid: 65533).name.should eq(".hidden")
        end
      end

      it "refuses homes that are not plain absolute paths" do
        with_users_root do |db, _|
          ["/../..", "/home/../..", "relative/home", "/home//alice", "/home/./alice", "/home/alice/", ""].each do |home|
            expect_raises(SecU::InvalidError) { db.add_user("alice", home: home) }
          end
          db.add_user("bob", home: "/home/bob").home.should eq("/home/bob")
          expect_raises(SecU::InvalidError) { db.update_user("bob", home: "/x/../y") }
        end
      end

      it "does not delete anything outside the root for a hostile home in master.passwd" do
        master = USERS_MASTER + "evil:*:2000:2000::0:0:Evil:/home/../keep:/bin/sh\n" \
                                "evil2:*:2001:2001::0:0:Evil:/home:/bin/sh\n" \
                                "evil3:*:2002:2002::0:0:Evil://:/bin/sh\n"
        with_users_root(master: master) do |db, dir|
          Dir.mkdir_p(File.join(dir, "keep"))
          File.write(File.join(dir, "keep/precious"), "x")
          Dir.mkdir_p(File.join(dir, "home"))
          File.write(File.join(dir, "home/other"), "x")
          %w[evil evil2 evil3].each do |name|
            expect_raises(SecU::InvalidError) { db.delete_user(name, remove_home: true) }
            # refused before any change: the account is still there
            db.user?(name).should_not be_nil
          end
          File.exists?(File.join(dir, "keep/precious")).should be_true
          File.exists?(File.join(dir, "home/other")).should be_true
        end
      end

      it "removes a normal home tree" do
        with_users_root do |db, dir|
          uid, gid = sec_ids
          db.add_user("alice", uid: uid, gid: gid, create_group: false, create_home: true)
          home = File.join(dir, "home/alice")
          Dir.exists?(home).should be_true
          File.write(File.join(home, "file"), "x")
          Dir.mkdir(File.join(home, "sub"))
          File.write(File.join(home, "sub/deep"), "x")
          db.delete_user("alice", remove_home: true)
          Dir.exists?(home).should be_false
          Dir.exists?(File.join(dir, "home")).should be_true
        end
      end
    end

    describe "symlinks below the root (CORE-2)" do
      it "does not create a home through a symlinked parent directory" do
        with_users_root do |db, dir|
          with_outside do |outside|
            File.symlink(outside, File.join(dir, "home"))
            uid, gid = sec_ids
            expect_raises(SecU::SystemError) do
              db.add_user("alice", uid: uid, gid: gid, create_group: false, create_home: true)
            end
            Dir.children(outside).should be_empty
            # the failed call left no account behind
            db.user?("alice").should be_nil
          end
        end
      end

      it "unlinks a symlinked home instead of following it" do
        with_users_root do |db, dir|
          with_outside do |outside|
            File.write(File.join(outside, "precious"), "x")
            Dir.mkdir_p(File.join(dir, "home"))
            File.symlink(outside, File.join(dir, "home/alice"))
            uid, gid = sec_ids
            db.add_user("alice", uid: uid, gid: gid, create_group: false)
            db.delete_user("alice", remove_home: true)
            File.exists?(File.join(outside, "precious")).should be_true
            File.symlink?(File.join(dir, "home/alice")).should be_false
          end
        end
      end

      it "does not delete through a symlinked parent in strict mode" do
        with_users_root do |_, dir|
          with_outside do |outside|
            Dir.mkdir_p(File.join(outside, "alice"))
            File.write(File.join(outside, "alice/precious"), "x")
            File.symlink(outside, File.join(dir, "home"))
            strict = SecU::Database.new(dir, FreeBSD::SafeFS::Resolve::NoFollow)
            uid, gid = sec_ids
            strict.add_user("alice", uid: uid, gid: gid, create_group: false)
            expect_raises(SecU::SystemError) { strict.delete_user("alice", remove_home: true) }
            File.exists?(File.join(outside, "alice/precious")).should be_true
          end
        end
      end

      it "follows a relative symlink that stays inside the root (usr/home)" do
        with_users_root do |db, dir|
          Dir.mkdir_p(File.join(dir, "usr/home"))
          File.symlink("usr/home", File.join(dir, "home"))
          uid, gid = sec_ids
          db.add_user("alice", uid: uid, gid: gid, create_group: false, create_home: true)
          Dir.exists?(File.join(dir, "usr/home/alice")).should be_true
        end
      end
    end

    describe "skeleton copy (CORE-3)" do
      it "does not copy through symlinks and strips special mode bits" do
        with_users_root do |db, dir|
          with_outside do |outside|
            File.write(File.join(outside, "secret"), "hashes")
            skel = File.join(dir, "usr/share/skel")
            Dir.mkdir_p(File.join(skel, "dot.config"))
            File.symlink(File.join(outside, "secret"), File.join(skel, "dot.profile"))
            File.symlink(outside, File.join(skel, "dot.link"))
            File.write(File.join(skel, "dot.shrc"), "# rc\n")
            File.chmod(File.join(skel, "dot.shrc"), 0o4755)
            File.write(File.join(skel, "dot.config/inner"), "inner\n")
            uid, gid = sec_ids
            db.add_user("alice", uid: uid, gid: gid, create_group: false, create_home: true)
            home = File.join(dir, "home/alice")
            File.exists?(File.join(home, ".profile")).should be_false
            File.symlink?(File.join(home, ".profile")).should be_false
            File.symlink?(File.join(home, ".link")).should be_false
            File.read(File.join(home, ".shrc")).should eq("# rc\n")
            (File.info(File.join(home, ".shrc")).permissions.value & 0o7000).should eq(0)
            File.read(File.join(home, ".config/inner")).should eq("inner\n")
          end
        end
      end
    end

    describe "rollback of a failed add_user (CORE-10)" do
      it "removes the home, the account and the private group when the skeleton cannot be copied" do
        with_users_root do |db, dir|
          skel = File.join(dir, "usr/share/skel")
          deep = File.join([skel] + (1..FreeBSD::Users::SkelCopy::MAX_DEPTH + 3).map { |i| "d#{i}" })
          Dir.mkdir_p(deep)
          File.write(File.join(skel, "dot.profile"), "# ok\n")
          uid, _ = sec_ids
          expect_raises(SecU::InvalidError, /nested deeper/) do
            db.add_user("alice", uid: uid, create_home: true)
          end
          Dir.exists?(File.join(dir, "home/alice")).should be_false
          db.user?("alice").should be_nil
          db.group?("alice").should be_nil
          # an add_user without the hostile skeleton works afterwards
          FileUtils.rm_rf(File.join(skel, "d1"))
          db.add_user("alice", uid: uid, create_home: true).uid.should eq(uid)
          Dir.exists?(File.join(dir, "home/alice")).should be_true
        end
      end

      it "leaves a clean home when the skeleton has unreadable files and symlink loops" do
        with_users_root do |db, dir|
          skel = File.join(dir, "usr/share/skel")
          Dir.mkdir_p(skel)
          File.write(File.join(skel, "dot.secret"), "x")
          File.chmod(File.join(skel, "dot.secret"), 0o000)
          File.symlink("dot.loop", File.join(skel, "dot.loop"))
          File.write(File.join(skel, "dot.ok"), "ok\n")
          uid, gid = sec_ids
          begin
            db.add_user("alice", uid: uid, gid: gid, create_group: false, create_home: true)
            home = File.join(dir, "home/alice")
            File.read(File.join(home, ".ok")).should eq("ok\n")
            File.symlink?(File.join(home, ".loop")).should be_false
          ensure
            File.chmod(File.join(skel, "dot.secret"), 0o600)
          end
        end
      end

      it "never removes a home that existed before" do
        with_users_root do |db, dir|
          home = File.join(dir, "home/alice")
          Dir.mkdir_p(home)
          File.write(File.join(home, "mine"), "keep")
          uid, gid = sec_ids
          db.add_user("alice", uid: uid, gid: gid, create_group: false, create_home: true)
          File.read(File.join(home, "mine")).should eq("keep")
        end
      end
    end

    describe "passwords and ids (CORE-9)" do
      it "refuses a password that is not a hash, '*' or '*LOCKED*...'" do
        with_users_root do |db, _|
          expect_raises(SecU::InvalidError) { db.add_user("alice", password: "hunter2") }
          expect_raises(SecU::InvalidError) { db.add_user("alice", password: "") }
          db.add_user("alice", password: "*").password.should eq("*")
          expect_raises(SecU::InvalidError) { db.set_password("alice", "plaintext") }
          expect_raises(SecU::InvalidError) { db.set_password("alice", "") }
          hash = FreeBSD::Crypt.sha512("s3cret")
          db.set_password("alice", hash).password.should eq(hash)
          db.set_password("alice", "", allow_empty: true).passwordless?.should be_true
        end
      end

      it "hashes with 100000 rounds by default" do
        with_users_root do |db, _|
          db.add_user("alice")
          db.change_password("alice", "x").password.should start_with("$6$rounds=100000$")
        end
      end

      it "does not show the hash in inspect or to_s" do
        hash = FreeBSD::Crypt.sha512("s3cret")
        user = SecU::User.new("a", hash, 1, 1, "", 0, 0, "", "/home/a", "/bin/sh")
        user.inspect.should_not contain(hash)
        user.to_s.should_not contain(hash)
        user.inspect.should contain("REDACTED")
        "#{user}".should_not contain("$6$")
      end

      it "refuses uid 0 or gid 0 unless asked" do
        master = "daemon:*:1:1::0:0:d:/root:/usr/sbin/nologin\n"
        group = "daemon:*:1:\nwheel:*:0:\n"
        with_users_root(master: master, group: group) do |db, _|
          expect_raises(SecU::InvalidError, /superuser/) { db.add_user("toor", uid: 0) }
          expect_raises(SecU::InvalidError, /superuser/) { db.add_user("toor", uid: 3000, gid: 0) }
          db.add_user("toor", uid: 0, gid: 0, allow_zero_id: true).uid.should eq(0)
        end
      end
    end

    describe "libutil handling (CORE-10)" do
      it "does not leave a temporary file behind when libutil rejects a record" do
        with_users_root do |db, dir|
          expect_raises(SecU::InvalidError) { db.add_user("alice", gecos: "a:b") }
          expect_raises(SecU::InvalidError) { db.add_user("alice", gecos: "a\nb") }
          Dir.children(File.join(dir, "etc")).select { |name| name.starts_with?("pw.") || name.starts_with?("gr.") }.should be_empty
          db.user?("alice").should be_nil
        end
      end
    end
  end
{% end %}
