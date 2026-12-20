require "./spec_helper"

private alias U = FreeBSD::Users

# Root-only (CI). Edits happen in a temporary root prefix, never in the
# VM's real /etc/master.passwd and /etc/group (libutil takes a directory,
# so no snapshot-and-restore is needed). The process-wide calls
# (setloginclass, setusercontext) run in a forked child.
describe "FreeBSD::Users (root)" do
  it "reads the real master.passwd of the host" do
    pending!("requires root") unless USERS_ROOT
    db = U::Database.new("/")
    root = db.user("root")
    root.uid.should eq(0)
    # (root may have an empty password, as on a fresh CI image)
    root.password.should eq(`/usr/sbin/pw usershow root`.chomp.split(':')[1])
    db.group("wheel").gid.should eq(0)
    db.users.map(&.name).should contain("nobody")
  end

  it "creates a home directory from skel, owned by the user" do
    pending!("requires root") unless USERS_ROOT
    with_users_root do |db, dir|
      Dir.mkdir_p(File.join(dir, "usr/share/skel"))
      File.write(File.join(dir, "usr/share/skel/dot.profile"), "# profile\n")
      user = db.add_user("alice", uid: 4321, home: "/home/alice", shell: "/bin/sh", create_home: true)
      home = File.join(dir, "home/alice")
      File.info(home).owner_id.to_s.should eq("4321")
      File.info(home).group_id.to_s.should eq(user.gid.to_s)
      File.info(home).permissions.value.should eq(0o755)
      File.read(File.join(home, ".profile")).should eq("# profile\n")
      File.info(File.join(home, ".profile")).owner_id.to_s.should eq("4321")
      db.delete_user("alice", remove_home: true)
      Dir.exists?(home).should be_false
    end
  end

  it "shows the full record, class and expire included, through pw(8)" do
    pending!("requires root") unless USERS_ROOT
    with_users_root do |db, dir|
      db.add_user("alice", login_class: "staff", expire: 4_102_444_800, gecos: "Al")
      db.lock_user("alice")
      pw_cmd(dir, ["usershow", "alice"]).should contain("alice:*LOCKED**:1001:1001:staff:0:4102444800:Al:")
    end
  end

  it "moves the process into a login class with setloginclass(2)" do
    pending!("requires root") unless USERS_ROOT
    code = users_in_child do
      before = U::LoginClass.current
      U::LoginClass.current = "crusers_probe"
      U::LoginClass.current == "crusers_probe" && before != "crusers_probe" ? 0 : 1
    end
    code.should eq(0)
  end

  it "applies a class with setusercontext(3) (umask and login class)" do
    pending!("requires root") unless USERS_ROOT
    with_users_root do |db|
      user = db.add_user("alice", login_class: "default", create_group: false)
      code = users_in_child do
        lc = U::LoginClass.for(user)
        lc.setup(user, user.uid, U::LoginClass::Context::Umask | U::LoginClass::Context::KernelClass)
        # umask=022 in the default class; setusercontext reports the old mask
        mask = LibC.umask(0o077)
        mask == 0o022 && U::LoginClass.current == "default" ? 0 : 1
      end
      code.should eq(0)
    end
  end
end
