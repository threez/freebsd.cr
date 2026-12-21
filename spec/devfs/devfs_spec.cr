require "./spec_helper"

alias DevfsRule = FreeBSD::Devfs::Rule

describe FreeBSD::Devfs::Rule do
  it "builds rules and prints them like devfs(8)" do
    DevfsRule.new("bpf*", unhide: true).to_s.should eq("path bpf* unhide")
    DevfsRule.new(hide: true).to_s.should eq("hide")
    DevfsRule.new(type: :disk, hide: true, number: 300).to_s.should eq("300 type disk hide")
    DevfsRule.new("tun*", user: 0, group: 0, mode: 0o660).to_s.should eq("path tun* user 0 group 0 mode 660")
    DevfsRule.new("with space", unhide: true).to_s.should eq("path 'with space' unhide")
    DevfsRule.including(4).to_s.should eq("include 4")
    DevfsRule.new(user: "root").user.should eq(0)
    DevfsRule.new(group: "wheel").group.should eq(0)
    DevfsRule.new(unhide: true).with_number(700).number.should eq(700)
  end

  it "rejects rules the kernel would not take" do
    expect_raises(ArgumentError, /needs an action/) { DevfsRule.new("null") }
    expect_raises(ArgumentError, /both hide and unhide/) { DevfsRule.new(hide: true, unhide: true) }
    expect_raises(ArgumentError, /mode/) { DevfsRule.new(mode: 0o17777) }
    expect_raises(ArgumentError, /included ruleset/) { DevfsRule.including(0) }
    expect_raises(ArgumentError, /patterns/) { DevfsRule.new("x" * 200, hide: true) }
    expect_raises(ArgumentError, /NUL/) { DevfsRule.new("null\0*", hide: true) }
    expect_raises(ArgumentError, /no such user/) { DevfsRule.new(user: "no-such-user-crspec") }
  end

  it "parses devfs(8) rule syntax" do
    rule = DevfsRule.parse("add 300 path 'pts/*' unhide mode 620 group 0")
    rule.number.should eq(300)
    rule.pattern.should eq("pts/*")
    rule.visibility.should eq(DevfsRule::Visibility::Unhide)
    rule.mode.should eq(0o620)
    rule.group.should eq(0)
    DevfsRule.parse("path \"a b\" hide").pattern.should eq("a b")
    DevfsRule.parse("type tty unhide").type.should eq(DevfsRule::DeviceType::Tty)
    DevfsRule.parse("add include $base", {"base" => 7}).included.should eq(7)
    DevfsRule.parse(DevfsRule.new("x*", user: 5, mode: 0o640).to_s).should eq(DevfsRule.new("x*", user: 5, mode: 0o640))
  end

  it "rejects malformed rule lines" do
    ["add path", "add path x", "add path x explode", "type floppy hide", "mode 9z unhide",
     "include $nope", "path 'x hide"].each do |text|
      expect_raises(FreeBSD::Devfs::ParseError) { DevfsRule.parse(text) }
    end
  end

  it "converts to and from the kernel's struct" do
    {% if flag?(:freebsd) %}
      rule = DevfsRule.new("bpf*", type: :tty, unhide: true, user: 1, group: 2, mode: 0o600, number: 400)
      raw = rule.to_lib(1234)
      raw.dr_id.should eq((1234_u32 << 16) | 400)
      raw.dr_magic.should eq(LibDevfs::DEVFS_MAGIC)
      DevfsRule.from_lib(raw).should eq(rule)
      DevfsRule.from_lib(DevfsRule.including(9).to_lib(3)).included.should eq(9)
    {% end %}
  end
end

describe FreeBSD::Devfs::Rules do
  it "collects one rule per directive" do
    rules = FreeBSD::Devfs::Rules.new
    rules.include_ruleset 4
    rules.hide
    rules.unhide "null", "zero"
    rules.hide type: :disk
    rules.rule "bpf*", group: 0, mode: 0o660
    rules.rule "path 'usb/*' unhide"
    rules.entries.map(&.to_s).should eq([
      "include 4", "hide", "path null unhide", "path zero unhide", "type disk hide",
      "path bpf* group 0 mode 660", "path usb/* unhide",
    ])
  end
end

describe "FreeBSD::Devfs devfs.rules" do
  it "parses named rulesets and resolves names" do
    definitions = FreeBSD::Devfs.parse_conf(DEFAULT_RULES)
    definitions.map { |d| {d.name, d.number} }.should eq([
      {"devfsrules_hide_all", 1}, {"devfsrules_unhide_basic", 2},
      {"devfsrules_unhide_login", 3}, {"devfsrules_jail", 4},
    ])
    jail = definitions.last
    jail.ruleset.should eq(FreeBSD::Devfs.ruleset(4))
    jail.rules.map(&.to_s).should eq(["include 1", "include 2", "include 3", "path fuse unhide", "path zfs unhide"])
  end

  it "resolves names across files and names bad lines" do
    names = {} of String => Int32
    FreeBSD::Devfs.parse_conf(DEFAULT_RULES, names)
    mine = FreeBSD::Devfs.parse_conf("[web=100]\nadd include $devfsrules_jail\nadd path pf unhide\n", names)
    mine.first.rules.first.included.should eq(4)
    expect_raises(FreeBSD::Devfs::ParseError, "x.rules:1:") { FreeBSD::Devfs.parse_conf("add hide", source: "x.rules") }
    expect_raises(FreeBSD::Devfs::ParseError, "x.rules:3:") do
      FreeBSD::Devfs.parse_conf("[a=1]\nadd hide\nshow\n", source: "x.rules")
    end
  end

  it "reads files, skipping missing ones" do
    path = File.tempname("devfs", ".rules")
    begin
      File.write(path, "[crspec=77]\nadd path null unhide\n")
      definitions = FreeBSD::Devfs.read_conf([path, "/nonexistent/devfs.rules"])
      definitions.map(&.number).should eq([77])
    ensure
      File.delete?(path)
    end
  end
end

describe FreeBSD::Devfs do
  it "needs root for the rule ioctls" do
    {% if flag?(:freebsd) %}
      next if DEVFS_ROOT
      expect_raises(FreeBSD::Devfs::PermissionError) { FreeBSD::Devfs.rulesets }
    {% else %}
      expect_raises(FreeBSD::Devfs::UnsupportedPlatformError) { FreeBSD::Devfs.rulesets }
    {% end %}
  end

  it "rejects ruleset 0" do
    expect_raises(ArgumentError, /0 means none/) { FreeBSD::Devfs.ruleset(0) }
  end

  it "records devfs rules in jail specs and mounts devfs with them" do
    spec = FreeBSD::Jail.spec("web") do
      path "/jails/web"
      devfs_rules(1500) do
        hide
        unhide "null", "zero"
      end
      mount_devfs
      mount_devfs "/other/dev", ruleset: 4
      mount_devfs "/raw/dev", ruleset: 0
    end
    spec.devfs_rules.map(&.to_s).should eq(["hide", "path null unhide", "path zero unhide"])
    spec.devfs_rules_number.should eq(1500)
    spec.host_mounts.map(&.options).should eq([[{"ruleset", "1500"}], [{"ruleset", "4"}], [] of {String, String?}])

    plain = FreeBSD::Jail.spec("db") { path "/j"; devfs_ruleset 5; mount_devfs }
    plain.host_mounts.first.options.should eq([{"ruleset", "5"}])
    FreeBSD::Jail.spec("x") { path "/j"; mount_devfs }.host_mounts.first.options.should eq([{"ruleset", "4"}])
  end
end
