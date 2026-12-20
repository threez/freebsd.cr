# Entry point for user, group and login class management without pw(8):
# reading and editing master.passwd and group (on the host or under a
# root prefix such as a jail or a mounted disk), password hashes, and
# login.conf(5) classes.
#
# Provides:
# - `FreeBSD::Users::Database` — read and edit the user and group files
# - `FreeBSD::Users::User` / `Group` — the records
# - `FreeBSD::Users::LoginClass` — typed login.conf(5) capability lookup,
#   `setloginclass(2)` and `setusercontext(3)`
#
# ```
# require "freebsd/users"
#
# db = FreeBSD::Users::Database.new("/jails/web") # or "/" for the host
# db.add_user("deploy", shell: "/bin/sh", password: FreeBSD::Crypt.sha512("s3cret"))
# db.add_member("wheel", "deploy")
# db.user?("deploy").try(&.uid)
# ```
#
# Edits go through libutil's `pw_lock` / `pw_tmp` / `pw_copy` / `pw_mkdb`
# and `gr_*`, the same code as pw(8) and vipw(8): the master file is
# locked, rewritten through a temporary file and `pwd_mkdb(8)` rebuilds
# the databases.
module FreeBSD::Users
  # True when running on a platform with libutil's pw_* (FreeBSD).
  SUPPORTED = {{ flag?(:freebsd) }}
end

require "./cloud_init/errors"
require "./cloud_init/lib_crypt"
require "./cloud_init/crypt"
require "./atomic_file"
require "./users/errors"
require "./users/lib_users"
require "./users/records"
require "./users/parser"
require "./users/database"
require "./users/login_class"
