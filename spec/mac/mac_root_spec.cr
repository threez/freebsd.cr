require "./spec_helper"

private alias BSDE = FreeBSD::MAC::BSDExtended
private alias PortACL = FreeBSD::MAC::PortACL
private alias MacDo = FreeBSD::MAC::Do

private def ugidfw_list : String
  output = IO::Memory.new
  Process.run("/usr/sbin/ugidfw", ["list"], output: output)
  output.to_s
end

# Root-only (CI): loads the policy modules and always removes the rules
# and restores the sysctls it changed, so later specs run unrestricted.
describe "FreeBSD::MAC (root)" do
  it "manages and enforces mac_bsdextended rules" do
    pending!("requires root") unless MAC_ROOT
    FreeBSD::MAC.load(:bsdextended)
    FreeBSD::MAC.load(:bsdextended) # loaded already: nothing to do
    FreeBSD::MAC.loaded?(:bsdextended).should be_true
    file = File.tempname("crmac")
    File.write(file, "secret")
    File.chown(file, 0, 54321)
    File.chmod(file, 0o644)
    numbers = [] of Int32
    first_match = BSDE.first_match?
    logging = BSDE.logging?
    begin
      as_nobody("/bin/cat", file).should eq({0, "secret"})
      rule = BSDE::Rule.build do
        subject uid: "nobody"
        object gid: 54321
        mode :none
      end
      number = BSDE.add(rule)
      numbers << number
      BSDE.rule?(number).should eq(rule)
      BSDE.rules.find { |entry| entry.number == number }.try(&.rule).should eq(rule)
      ugidfw_list.should contain("#{number} subject uid nobody object gid 54321 mode n")
      BSDE.count.should be >= 1
      BSDE.slots.should be > number
      BSDE.enabled?.should be_true

      code, output = as_nobody("/bin/cat", file)
      code.should_not eq(0)
      output.should contain("Permission denied")
      File.read(file).should eq("secret") # root is not the subject

      # set: a numbered slot, replaced in place.
      slot = number + 5
      BSDE.set(slot) { subject uid: 65533; object gid: 54321; mode :read }
      numbers << slot
      BSDE.rule?(slot).try(&.mode).should eq(BSDE::Mode::Read)
      BSDE.set(slot, "subject uid 65533 object gid 54321 mode rs")
      BSDE.rule?(slot).try(&.mode).should eq(BSDE::Mode::Read | BSDE::Mode::Stat)
      BSDE.rule?(slot + 1).should be_nil

      BSDE.delete(number)
      numbers.delete(number)
      BSDE.rule?(number).should be_nil
      as_nobody("/bin/cat", file).should eq({0, "secret"})
      expect_raises(FreeBSD::MAC::Error) { BSDE.delete(number) }

      BSDE.first_match = !first_match
      BSDE.first_match?.should eq(!first_match)
      BSDE.logging = !logging
      BSDE.logging?.should eq(!logging)
    ensure
      numbers.each { |slot_number| BSDE.delete(slot_number) rescue nil }
      BSDE.first_match = first_match rescue nil
      BSDE.logging = logging rescue nil
      File.delete(file) if File.exists?(file)
    end
  end

  it "lets a user bind a low port with mac_portacl" do
    pending!("requires root") unless MAC_ROOT
    FreeBSD::MAC.load(:portacl)
    saved_rules = FreeBSD::MAC.sysctl_string(PortACL::RULES_SYSCTL)
    reserved = FreeBSD::MAC.sysctl_int("net.inet.ip.portrange.reservedhigh")
    port_high = PortACL.port_high
    begin
      # Below reservedhigh the kernel's own privilege check refuses first.
      FreeBSD::MAC.sysctl_set_int("net.inet.ip.portrange.reservedhigh", 0)
      PortACL.enabled?.should be_true
      PortACL.superuser_exempt?.should be_true
      PortACL.autoport_exempt?.should be_true
      PortACL.clear
      PortACL.rules.should be_empty
      listen = {"/usr/bin/timeout", "2", "/usr/bin/nc", "-l", "127.0.0.1", "79"}
      as_nobody(*listen)[0].should eq(1) # nc: Permission denied

      PortACL.rules = PortACL.build { allow user: "nobody", tcp: 79 }
      PortACL.rules.map(&.to_s).should eq(["uid:65534:tcp:79"])
      as_nobody(*listen)[0].should eq(124) # listened until timeout(1) ended it

      PortACL.add("gid:65534:udp:53")
      PortACL.add("gid:65534:udp:53")
      FreeBSD::MAC.sysctl_string(PortACL::RULES_SYSCTL).should eq("uid:65534:tcp:79,gid:65534:udp:53")
      PortACL.delete("uid:65534:tcp:79")
      PortACL.rules.map(&.to_s).should eq(["gid:65534:udp:53"])
      as_nobody(*listen)[0].should eq(1)

      PortACL.port_high = 78 # port 79 is no longer controlled
      as_nobody(*listen)[0].should eq(124)
    ensure
      FreeBSD::MAC.sysctl_set_string(PortACL::RULES_SYSCTL, saved_rules) rescue nil
      PortACL.port_high = port_high rescue nil
      FreeBSD::MAC.sysctl_set_int("net.inet.ip.portrange.reservedhigh", reserved) rescue nil
    end
  end

  it "allows credential changes through mdo with mac_do, also per jail" do
    pending!("requires root") unless MAC_ROOT
    pending!("no /usr/bin/mdo") unless File.exists?("/usr/bin/mdo")
    FreeBSD::MAC.load(:do)
    saved = FreeBSD::MAC.sysctl_string(MacDo::RULES_SYSCTL)
    become_root = {"/usr/bin/mdo", "-i", "-u", "root", "/usr/bin/id", "-u"}
    begin
      MacDo.enabled?.should be_true
      MacDo.clear
      as_nobody(*become_root)[0].should_not eq(0)

      MacDo.rules = MacDo.build { allow uid: "nobody", to: "uid=0" }
      MacDo.rules.map(&.to_s).should eq(["uid=65534>uid=0"])
      as_nobody(*become_root).should eq({0, "0\n"})

      # The kernel checks rules too (gid flags with a uid target).
      expect_raises(FreeBSD::MAC::InvalidError) { FreeBSD::MAC.sysctl_set_string(MacDo::RULES_SYSCTL, "uid=1>+uid=0") }
      MacDo.rules.map(&.to_s).should eq(["uid=65534>uid=0"])
      MacDo.print_parse_error?.should be_a(Bool)

      MacDo.clear
      spec = FreeBSD::Jail.spec("crmacdo#{Process.pid}") do
        path "/"
        mac_do "uid=65534>uid=0"
      end
      FreeBSD::Jail.with(spec) do |jail|
        jail["mac.do.rules"].should eq("uid=65534>uid=0")
        jail["mac.do"].should eq("new")
        output = IO::Memory.new
        status = jail.run("/usr/sbin/chroot", ["-u", "nobody", "-g", "nobody", "/"] + become_root.to_a, output: output, error: output)
        {status.exit_code, output.to_s}.should eq({0, "0\n"})
      end
      as_nobody(*become_root)[0].should_not eq(0) # the host's rules stay empty
    ensure
      FreeBSD::MAC.sysctl_set_string(MacDo::RULES_SYSCTL, saved) rescue nil
    end
  end
end
