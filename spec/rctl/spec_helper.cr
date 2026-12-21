require "../spec_helper"
require "../../src/freebsd/rctl"
require "../../src/freebsd/jail/all"

# Every rctl call needs root and a kernel with kern.racct.enable=1 (a boot
# tunable the CI VM sets in /boot/loader.conf before rebooting).
RCTL_AS_ROOT = {{ flag?(:freebsd) }} && LibC.getuid == 0
RCTL_ROOT    = RCTL_AS_ROOT && FreeBSD::Rctl.enabled?
RCTL_SKIP    = RCTL_AS_ROOT ? "kern.racct.enable is 0 (set it in /boot/loader.conf and reboot)" : "requires root"

# A login class name unique to this run: rules for it touch nothing else.
def test_loginclass(tag : String) : String
  "crspec_#{tag}_#{Process.pid}"
end

# A uid nobody on the test system uses.
def unused_uid : Int32
  (60_000..65_000).find { |uid| System::User.find_by?(id: uid.to_s).nil? } || raise "no free uid"
end

def test_jail_name(tag : String) : String
  "crspec_#{tag}_#{Process.pid}_#{Random.rand(1_000_000)}"
end

# Removes every rule for `subject` afterwards, whatever happens.
def with_clean_rules(subject : FreeBSD::Rctl::Subject, &)
  yield subject
ensure
  subject.unlimit rescue nil
end
