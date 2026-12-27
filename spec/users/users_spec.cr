require "./spec_helper"

private alias U = FreeBSD::Users

describe "FreeBSD::Users::Parser" do
  it "parses master.passwd, skipping comments, blanks and NIS lines" do
    text = "# comment\n\n+@netgroup:::::::::\n-baduser\n#{USERS_MASTER}"
    users = U::Parser.master(text)
    users.map(&.name).should eq(["root", "daemon", "nobody"])
    root = users.first
    root.uid.should eq(0)
    root.shell.should eq("/bin/csh")
    root.gecos.should eq("Charlie &")
    root.login_class.should eq("")
    root.locked?.should be_true
    root.full_name.should eq("Charlie &")
  end

  it "reads empty change and expire fields as 0, like passwd(5)" do
    user = U::Parser.master("a:*:1:1:::::/:/bin/sh\n").first
    user.change.should eq(0)
    user.expire.should eq(0)
  end

  it "parses passwd(5) and group(5)" do
    U::Parser.passwd("a:*:10:20:Al,x:/home/a:/bin/sh\n").first.should eq(
      U::User.new("a", "*", 10, 20, "", 0, 0, "Al,x", "/home/a", "/bin/sh"))
    groups = U::Parser.group("wheel:*:0:root, alice,\nempty:*:7:\n")
    groups.first.members.should eq(["root", "alice"])
    groups.last.members.should be_empty
    groups.last.gid.should eq(7)
  end

  it "rejects malformed lines with the file and line number" do
    ex = expect_raises(U::InvalidError, /master.passwd line 2/) { U::Parser.master("a:*:1:1::0:0::/:/bin/sh\nbroken\n") }
    ex.op.should eq("parse")
    expect_raises(U::InvalidError, /bad id/) { U::Parser.group("g:*:x:\n") }
    expect_raises(U::InvalidError, /bad time/) { U::Parser.master("a:*:1:1::x:0::/:/bin/sh\n") }
    expect_raises(U::InvalidError, /group line 1/) { U::Parser.group("g:*:1\n") }
  end

  it "round-trips records through to_line" do
    U::Parser.master(USERS_MASTER).each { |user| U::Parser.master(user.to_line).should eq([user]) }
    U::Parser.group(USERS_GROUP).each { |group| U::Parser.group(group.to_line).should eq([group]) }
  end

  it "formats the passwd(5) line like pwd_mkdb(8)" do
    user = U::Parser.master(USERS_MASTER).first
    user.to_passwd_line.should eq("root:*:0:0:Charlie &:/root:/bin/csh")
  end
end

describe "FreeBSD::Users validation" do
  it "rejects names and fields that would corrupt the files" do
    ["", "-x", "a:b", "a b", "a\nb", "x" * 33, "ü"].each do |name|
      expect_raises(U::InvalidError) { U.validate_name!(name, "user") }
    end
    ["a", "a.b-c_d", "A1", "host$", "x" * 32].each { |name| U.validate_name!(name, "user") }
    user = U::User.new("a", "*", 1, 1, "", 0, 0, "x:y", "/", "/bin/sh")
    expect_raises(U::InvalidError, /must not contain/) { user.to_line }
    expect_raises(U::InvalidError) { user.with(gecos: "a\nroot::0:0::0:0::/:/bin/sh").to_line }
  end

  it "reports expiry and password state" do
    user = U::User.new("a", "", 1, 1, "", 0, 100, "", "/", "/bin/sh")
    user.passwordless?.should be_true
    user.expired?(Time.unix(101)).should be_true
    user.expired?(Time.unix(99)).should be_false
    user.with(expire: 0_i64).expired?.should be_false
  end
end

describe "FreeBSD::Users::Database (temporary root)" do
  it "reads users and groups under a root prefix" do
    with_users_root do |db, dir|
      db.root.should eq(dir)
      db.users.map(&.name).should eq(["root", "daemon", "nobody"])
      db.user?("nobody").try(&.uid).should eq(65534)
      db.user?(1).try(&.name).should eq("daemon")
      db.user?("ghost").should be_nil
      expect_raises(U::NotFoundError, /ghost/) { db.user("ghost") }
      db.group?("wheel").try(&.members).should eq(["root"])
      db.groups_of("root").should eq(["wheel", "operator"])
      db.next_uid.should eq(1001)
      db.next_gid.should eq(1001)
    end
  end

  it "reports a missing root" do
    expect_raises(U::NotFoundError) { U::Database.new("/nonexistent-root").users }
    expect_raises(U::NotFoundError) { U::Database.new("/nonexistent-root").groups }
  end

  {% if flag?(:freebsd) %}
    it "adds a user with a private group and matches pw(8)" do
      with_users_root do |db, dir|
        user = db.add_user("alice", gecos: "Alice A", shell: "/bin/sh", login_class: "staff", groups: ["operator"])
        user.should eq(U::User.new("alice", "*", 1001, 1001, "staff", 0, 0, "Alice A", "/home/alice", "/bin/sh"))
        db.user("alice").should eq(user)
        db.group("alice").gid.should eq(1001)
        db.group("operator").members.should eq(["root", "alice"])
        db.groups_of("alice").should eq(["alice", "operator"])

        # the files keep their order and mode, the databases were rebuilt
        File.read(File.join(dir, "etc/master.passwd")).should start_with(USERS_MASTER)
        File.info(File.join(dir, "etc/master.passwd")).permissions.value.should eq(0o600)
        File.read(File.join(dir, "etc/passwd")).should contain("alice:*:1001:1001:Alice A:/home/alice:/bin/sh\n")
        # (non-root pw(8) shows the database without class and expire: read the file for those)
        File.read(File.join(dir, "etc/master.passwd")).should contain("\nalice:*:1001:1001:staff:0:0:Alice A:/home/alice:/bin/sh\n")
        pw_cmd(dir, ["usershow", "alice", "-7"]).should eq("alice:*:1001:1001:Alice A:/home/alice:/bin/sh")
        pw_cmd(dir, ["groupshow", "operator"]).should eq("operator:*:5:root,alice")
        pw_cmd(dir, ["groupshow", "alice"]).should eq("alice:*:1001:")
        pw_cmd(dir, ["usershow", "-u", "1001"]).should start_with("alice:")
      end
    end

    it "honours explicit ids, no private group, and refuses duplicates" do
      with_users_root do |db|
        user = db.add_user("svc", uid: 2000, gid: 65533, create_group: false, home: "/nonexistent")
        user.uid.should eq(2000)
        user.gid.should eq(65533)
        db.group?("svc").should be_nil
        db.add_user("nog", create_group: false).gid.should eq(65533)
        expect_raises(U::ExistsError, /svc exists/) { db.add_user("svc") }
        expect_raises(U::ExistsError, /uid 2000/) { db.add_user("other", uid: 2000) }
        expect_raises(U::ExistsError, /user daemon exists/) { db.add_user("daemon") }
        expect_raises(U::NotFoundError, /nosuch/) { db.add_user("x1", groups: ["nosuch"]) }
        db.user?("x1").should be_nil
        db.group?("x1").should be_nil
        expect_raises(U::InvalidError) { db.add_user("bad:name") }
        expect_raises(U::InvalidError) { db.add_user("ok", gecos: "a:b") }
        db.group?("ok").should be_nil # no private group left behind
        db.users.size.should eq(5)
      end
    end

    it "uses a private gid different from the uid when that one is taken" do
      with_users_root do |db|
        db.add_group("taken", gid: 1001)
        user = db.add_user("alice")
        user.uid.should eq(1001)
        user.gid.should eq(1002)
        db.group("alice").gid.should eq(1002)
      end
    end

    it "updates, renames, and keeps group membership consistent" do
      with_users_root do |db, dir|
        db.add_user("alice", groups: ["wheel"])
        db.update_user("alice", shell: "/bin/zsh", gecos: "Al", expire: 4_102_444_800).tap do |user|
          user.shell.should eq("/bin/zsh")
          user.expire.should eq(4_102_444_800)
        end
        renamed = db.update_user("alice", new_name: "alicia", uid: 2222)
        renamed.name.should eq("alicia")
        db.user?("alice").should be_nil
        db.group("wheel").members.should eq(["root", "alicia"])
        File.read(File.join(dir, "etc/master.passwd")).should contain("\nalicia:*:2222:1001::0:4102444800:Al:/home/alice:/bin/zsh\n")
        pw_cmd(dir, ["usershow", "alicia", "-7"]).should eq("alicia:*:2222:1001:Al:/home/alice:/bin/zsh")
        expect_raises(U::ExistsError) { db.update_user("alicia", new_name: "root") }
        expect_raises(U::ExistsError) { db.update_user("alicia", uid: 0) }
        expect_raises(U::NotFoundError) { db.update_user("ghost", shell: "/bin/sh") }
      end
    end

    it "deletes a user, its group memberships and its private group" do
      with_users_root do |db, dir|
        db.add_user("alice", groups: ["wheel", "operator"])
        db.delete_user("alice").name.should eq("alice")
        db.user?("alice").should be_nil
        db.group?("alice").should be_nil
        db.group("wheel").members.should eq(["root"])
        db.group("operator").members.should eq(["root"])
        File.read(File.join(dir, "etc/master.passwd")).should eq(USERS_MASTER)
        expect_raises(Exception, /usershow alice failed/) { pw_cmd(dir, ["usershow", "alice"]) }
        expect_raises(U::NotFoundError) { db.delete_user("alice") }
      end
    end

    it "keeps a shared primary group when deleting a user" do
      with_users_root do |db|
        db.add_user("alice")
        db.add_user("bob", gid: 1001)
        db.delete_user("alice")
        db.group?("alice").should_not be_nil
      end
    end

    it "sets, locks and unlocks passwords" do
      with_users_root do |db, dir|
        db.add_user("alice")
        hash = FreeBSD::Crypt.sha512("s3cret", "saltsalt")
        db.set_password("alice", hash).password.should eq(hash)
        db.lock_user("alice").should be_true
        db.lock_user("alice").should be_false
        db.user("alice").password.should eq("*LOCKED*#{hash}")
        File.read(File.join(dir, "etc/master.passwd")).should contain("alice:*LOCKED*#{hash}:")
        db.unlock_user("alice").should be_true
        db.unlock_user("alice").should be_false
        db.user("alice").password.should eq(hash)
        db.change_password("alice", "other", rounds: 1000).password.should start_with("$6$rounds=1000$")
      end
    end

    it "adds, updates and removes groups and members" do
      with_users_root do |db, dir|
        group = db.add_group("ops", members: ["root"])
        group.gid.should eq(1001)
        pw_cmd(dir, ["groupshow", "ops"]).should eq("ops:*:1001:root")
        db.add_member("ops", "daemon").should be_true
        db.add_member("ops", "daemon").should be_false
        db.group("ops").members.should eq(["root", "daemon"])
        db.remove_member("ops", "root").should be_true
        db.remove_member("ops", "root").should be_false
        db.update_group("ops", new_name: "operations", gid: 1500, members: ["nobody"]).tap do |updated|
          updated.name.should eq("operations")
          updated.gid.should eq(1500)
          updated.members.should eq(["nobody"])
        end
        db.group?("ops").should be_nil
        expect_raises(U::ExistsError) { db.add_group("wheel") }
        expect_raises(U::ExistsError) { db.add_group("fresh", gid: 5) }
        expect_raises(U::NotFoundError) { db.add_group("fresh", members: ["ghost"]) }
        expect_raises(U::NotFoundError) { db.add_member("ops", "daemon") }
        expect_raises(U::NotFoundError) { db.add_member("operations", "ghost") }
        db.delete_group("operations").gid.should eq(1500)
        expect_raises(U::NotFoundError) { db.delete_group("operations") }
        File.read(File.join(dir, "etc/group")).should eq(USERS_GROUP)
      end
    end

    it "refuses to delete a group that is a user's primary group" do
      with_users_root do |db|
        expect_raises(U::InvalidError, /primary group of daemon/) { db.delete_group("daemon") }
        db.group?("daemon").should_not be_nil
      end
    end

    it "reports a locked master.passwd and keeps the files intact" do
      with_users_root do |db, dir|
        File.open(File.join(dir, "etc/master.passwd")) do |locker|
          locker.flock_exclusive(blocking: false)
          ex = expect_raises(U::LockedError) { db.add_user("alice", create_group: false) }
          ex.op.should eq("pw_lock")
          ex.errno.should eq(Errno::EWOULDBLOCK)
        end
        File.read(File.join(dir, "etc/master.passwd")).should eq(USERS_MASTER)
        # the lock is released (and our pw_fini left no temp files behind)
        db.add_user("alice", create_group: false)
        Dir.children(File.join(dir, "etc")).sort.should eq(["group", "master.passwd", "passwd", "pwd.db", "spwd.db"])
      end
    end

    it "reports a locked group file" do
      with_users_root do |db, dir|
        File.open(File.join(dir, "etc/group")) do |locker|
          locker.flock_exclusive(blocking: false)
          expect_raises(U::LockedError) { db.add_group("ops") }
        end
      end
    end

    it "serialises concurrent edits from fibers" do
      with_users_root do |db|
        done = Channel(Nil).new
        8.times do |i|
          spawn do
            db.add_user("u#{i}", create_group: false)
            done.send(nil)
          end
        end
        8.times { done.receive }
        db.users.size.should eq(11)
        db.users.map(&.uid).uniq.size.should eq(11)
      end
    end

    it "rebuilds the databases so libc lookups on the root agree" do
      with_users_root do |db, dir|
        db.add_user("alice", uid: 4242, shell: "/bin/sh")
        pw_cmd(dir, ["usershow", "-n", "alice"]).should start_with("alice:")
        pw_cmd(dir, ["usershow", "-u", "4242"]).should start_with("alice:")
        pw_cmd(dir, ["usershow", "-n", "root"]).should start_with("root:")
      end
    end
  {% end %}
end

describe "FreeBSD::Users::LoginClass" do
  {% if flag?(:freebsd) %}
    it "reads capabilities typed from the host's login.conf" do
      lc = U::LoginClass.get("default")
      lc.name.should eq("default")
      lc.str("path").to_s.should contain("/usr/bin")
      lc.str("no-such-capability").should be_nil
      lc.num("priority").should eq(0)
      lc.num("no-such-capability").should be_nil
      lc.size("memorylocked").should eq(256 * 1024)
      lc.size("datasize").should eq(U::LoginClass::INFINITY) # unlimited
      lc.time("cputime").should eq(U::LoginClass::INFINITY)
      lc.time("no-such-capability").should be_nil
      lc.bool("ignoretime").should be_false # ignoretime@
      lc.str("passwd_format").should eq("sha512")
    end

    it "falls back to the default class for unknown and empty names" do
      U::LoginClass.get("no-such-class-xyz").name.should eq("default")
      U::LoginClass.get.name.should eq("default")
      U::LoginClass.exists?("default").should be_true
      U::LoginClass.exists?("no-such-class-xyz").should be_false
    end

    it "uses the class of a user, root for uid 0 when it has none" do
      with_users_root do |db|
        U::LoginClass.for(db.user("nobody")).name.should eq("default")
        U::LoginClass.for(db.user("root")).name.should eq(U::LoginClass.exists?("root") ? "root" : "default")
      end
    end

    it "rejects a closed class and bad values" do
      lc = U::LoginClass.get("default")
      lc.close
      expect_raises(U::Error, /closed/) { lc.str("path") }
      lc.close # idempotent
    end

    it "refuses setloginclass(2) for non-root and reads the current class" do
      pending!("run as non-root") if USERS_ROOT
      expect_raises(U::PermissionError) { U::LoginClass.current = "default" }
      U::LoginClass.current.should be_a(String)
    end

    it "matches the setusercontext(3) flag values to <login_cap.h>" do
      header = File.read("/usr/include/login_cap.h")
      {
        "LOGIN_SETGROUP" => U::LoginClass::Context::Group, "LOGIN_SETLOGIN" => U::LoginClass::Context::Login,
        "LOGIN_SETPATH" => U::LoginClass::Context::Path, "LOGIN_SETPRIORITY" => U::LoginClass::Context::Priority,
        "LOGIN_SETRESOURCES" => U::LoginClass::Context::Resources, "LOGIN_SETUMASK" => U::LoginClass::Context::Umask,
        "LOGIN_SETUSER" => U::LoginClass::Context::User, "LOGIN_SETENV" => U::LoginClass::Context::Env,
        "LOGIN_SETMAC" => U::LoginClass::Context::Mac, "LOGIN_SETCPUMASK" => U::LoginClass::Context::CpuMask,
        "LOGIN_SETLOGINCLASS" => U::LoginClass::Context::KernelClass,
      }.each do |name, flag|
        match = header.match(/^#define\s+#{name}\s+0x([0-9a-f]+)/m).not_nil!
        flag.value.should eq(match[1].to_u32(16))
      end
      header.match(/^#define\s+LOGIN_SETALL\s+0x([0-9a-f]+)/m).not_nil![1].to_u32(16).should eq(U::LoginClass::Context.all.value)
    end
  {% else %}
    pending "FreeBSD only"
  {% end %}
end
