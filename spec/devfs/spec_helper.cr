require "../spec_helper"
require "file_utils"
require "../../src/freebsd/devfs"
require "../../src/freebsd/mount"
require "../../src/freebsd/jail/all"

# Rule ioctls need root outside a jail (CI); other runs check parsing.
DEVFS_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0

# The rules of /etc/defaults/devfs.rules that the specs parse.
DEFAULT_RULES = <<-RULES
  # comment
  [devfsrules_hide_all=1]
  add hide

  [devfsrules_unhide_basic=2]
  add path log unhide
  add path null unhide
  add path zero unhide

  [devfsrules_unhide_login=3]
  add path 'ptyp*' unhide
  add path 'pts/*' unhide

  [devfsrules_jail=4]
  add include $devfsrules_hide_all
  add include $devfsrules_unhide_basic
  add include $devfsrules_unhide_login
  add path fuse unhide
  add path zfs unhide
  RULES

# A fresh directory with a devfs mounted on it (no ruleset), unmounted and
# removed afterwards.
def with_devfs_mount(tag : String, &)
  dir = File.join(Dir.tempdir, "crspec_devfs_#{tag}_#{Process.pid}_#{Random.rand(1_000_000)}")
  Dir.mkdir_p(dir)
  begin
    FreeBSD::Mount.devfs(dir)
    yield File.realpath(dir)
  ensure
    FreeBSD::Mount.unmount(dir, force: true) rescue nil
    FileUtils.rm_rf(dir)
  end
end

# A ruleset number nobody uses, cleared afterwards.
def with_free_ruleset(&)
  set = FreeBSD::Devfs.ruleset(FreeBSD::Devfs.free_number(2000))
  begin
    yield set
  ensure
    set.clear rescue nil
  end
end
