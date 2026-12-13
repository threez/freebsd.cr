require "./spec_helper"

private alias BSDE = FreeBSD::MAC::BSDExtended
private alias PortACL = FreeBSD::MAC::PortACL
private alias MacDo = FreeBSD::MAC::Do

describe FreeBSD::MAC do
  it "knows its policy modules" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    %i[bsdextended portacl do].each { |policy| FreeBSD::MAC.loaded?(policy).should be_a(Bool) }
    expect_raises(FreeBSD::MAC::InvalidError, /unknown policy :biba/) { FreeBSD::MAC.loaded?(:biba) }
    expect_raises(FreeBSD::MAC::InvalidError, /unknown policy/) { FreeBSD::MAC.load(:biba) }
  end

  it "reports a missing module when reading its rules" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    pending!("mac_portacl is loaded") if FreeBSD::MAC.loaded?(:portacl)
    expect_raises(FreeBSD::MAC::NotFoundError, /module loaded/) { PortACL.rules }
  end

  describe BSDE do
    it "parses and prints ugidfw rules" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      rule = BSDE::Rule.parse("add subject not uid 1001:1999 ! gid 0 jailid 3 object ! uid 0 filesys / suid ! sgid uid_of_subject type rd mode rsx")
      # A leading `not` negates every condition; `!` flips one back.
      rule.subject_uid.should eq(BSDE::IdRange.new(1001, 1999, true))
      rule.subject_gid.should eq(BSDE::IdRange.new(0, 0, false))
      rule.subject_jail.should eq(BSDE::Condition.new(3, true))
      rule.object_uid.should eq(BSDE::IdRange.new(0, 0, true))
      rule.object_gid.should be_nil
      rule.object_fsid.should_not be_nil
      rule.suid.should be_true
      rule.sgid.should be_false
      rule.uid_of_subject.should be_true
      rule.gid_of_subject.should be_nil
      rule.object_type.should eq(BSDE::Condition.new(BSDE::ObjectType::Regular | BSDE::ObjectType::Directory))
      rule.mode.should eq(BSDE::Mode::Read | BSDE::Mode::Stat | BSDE::Mode::Exec)
      rule.to_s.should start_with("subject ! uid ")
      rule.to_s.should end_with("type rd mode rsx")
      BSDE::Rule.parse(rule.to_s).should eq(rule)
      rule.inspect.should contain("BSDExtended::Rule subject")

      empty = BSDE::Rule.parse("subject object mode n")
      empty.to_s.should eq("subject object mode n")
      empty.mode.should eq(BSDE::Mode::None)
      empty.should_not eq(rule)
    end

    it "builds rules with the DSL" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      built = BSDE::Rule.build do
        subject uid: 1001...2000, gid: 0, negate: [:uid]
        object uid: 0, filesys: "/", type: [:regular, :directory], suid: false, uid_of_subject: true
        mode :read, :stat, :exec
      end
      built.should eq(BSDE::Rule.parse("subject ! uid 1001:1999 gid 0 object uid 0 filesys / ! suid uid_of_subject type rd mode rsx"))

      BSDE::Rule.build { mode :none }.to_s.should eq("subject object mode n")
      BSDE::Rule.build { object type: BSDE::ObjectType::All; mode "rswxa" }.to_s.should eq("subject object type a mode arswx")
      BSDE::Rule.build { subject not: true, jail: 2; object not: true, gid: 5; mode :write }.subject_jail
        .should eq(BSDE::Condition.new(2, true))
    end

    it "rejects bad rules" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      expect_raises(FreeBSD::MAC::InvalidError, /invalid uid: 'no-such-user-xyz'/) do
        BSDE::Rule.parse("subject uid no-such-user-xyz object mode n")
      end
      expect_raises(FreeBSD::MAC::InvalidError, /invalid ugidfw rule/) { BSDE::Rule.parse("subject object") }
      expect_raises(FreeBSD::MAC::InvalidError, /invalid ugidfw rule/) { BSDE::Rule.parse("object mode n") }
      expect_raises(FreeBSD::MAC::InvalidError, /needs a mode/) { BSDE::Rule.build { subject uid: 0 } }
      expect_raises(FreeBSD::MAC::InvalidError, /unknown mode :fly/) { BSDE::Rule.build { mode :fly } }
      expect_raises(FreeBSD::MAC::InvalidError, /unknown object type/) { BSDE::Rule.build { object type: [:door]; mode :none } }
      expect_raises(FreeBSD::MAC::InvalidError, /cannot negate :suid/) { BSDE::Rule.build { object negate: [:suid]; mode :none } }
    end

    it "lists no rules without the module" do
      {% unless flag?(:freebsd) %}
        pending!("FreeBSD only")
      {% end %}
      pending!("mac_bsdextended is loaded") if FreeBSD::MAC.loaded?(:bsdextended)
      expect_raises(FreeBSD::MAC::NotFoundError) { BSDE.rules }
    end
  end

  describe PortACL do
    it "parses and formats rules" do
      rules = PortACL.parse("uid:80:tcp:80, gid:53:udp:53,,")
      rules.should eq([
        PortACL::Rule.new(PortACL::IdType::Uid, 80, PortACL::Protocol::Tcp, 80),
        PortACL::Rule.new(PortACL::IdType::Gid, 53, PortACL::Protocol::Udp, 53),
      ])
      PortACL.format(rules).should eq("uid:80:tcp:80,gid:53:udp:53")
      PortACL.format(["UID:1:TCP:2"]).should eq("uid:1:tcp:2")
      PortACL.parse("").should be_empty
    end

    it "builds rules with the DSL" do
      rules = PortACL.build do
        allow user: 80, tcp: [80, 443]
        allow group: 53, udp: 53, tcp: 53
        allow user: "root", udp: 123
      end
      PortACL.format(rules).should eq("uid:80:tcp:80,uid:80:tcp:443,gid:53:tcp:53,gid:53:udp:53,uid:0:udp:123")
    end

    it "rejects bad rules" do
      {
        "uid:80:tcp"       => /idtype:id:protocol:port/,
        "pid:80:tcp:80"    => /uid or gid/,
        "uid:www:tcp:80"   => /names are not allowed/,
        "uid:80:sctp:80"   => /tcp or udp/,
        "uid:80:tcp:99999" => /invalid port/,
      }.each { |text, message| expect_raises(FreeBSD::MAC::InvalidError, message) { PortACL::Rule.parse(text) } }
      expect_raises(FreeBSD::MAC::InvalidError, /exactly one/) { PortACL.build { allow tcp: 80 } }
      expect_raises(FreeBSD::MAC::InvalidError, /exactly one/) { PortACL.build { allow user: 1, group: 1, tcp: 80 } }
      expect_raises(FreeBSD::MAC::InvalidError, /unknown user/) { PortACL.build { allow user: "no-such-user-xyz", tcp: 80 } }
      expect_raises(FreeBSD::MAC::InvalidError, /invalid port/) { PortACL.build { allow user: 1, tcp: 70000 } }
    end
  end

  describe MacDo do
    it "parses and formats rules" do
      rules = MacDo.parse(" uid=1001 > uid=0 ; gid=0>uid=0, gid=*, +gid=*, !gid=., -gid=5 ;; gid=-1>any")
      rules.size.should eq(3)
      rules[0].from_type.should eq(MacDo::IdType::Uid)
      rules[0].from_id.should eq(1001)
      rules[0].targets.should eq([MacDo::Target.new(MacDo::IdType::Uid, 0_u32)])
      rules[1].targets.map(&.to_s).should eq(["uid=0", "gid=*", "+gid=*", "!gid=.", "-gid=5"])
      rules[1].targets[2].should eq(MacDo::Target.new(MacDo::IdType::Gid, :any, '+'))
      rules[1].targets[3].id.should eq(:current)
      rules[2].from_id.should eq(UInt32::MAX)
      rules[2].targets.first.any_credentials?.should be_true
      MacDo.format(rules).should eq("uid=1001>uid=0;gid=0>uid=0,gid=*,+gid=*,!gid=.,-gid=5;gid=4294967295>any")
      MacDo.parse("uid=1>gid=any").first.targets.first.id.should eq(:any)
      MacDo.parse("").should be_empty
    end

    it "builds rules with the DSL" do
      rules = MacDo.build do
        allow uid: 1001, to: "uid=0"
        allow gid: "wheel", to: ["uid=0", "gid=*", MacDo::Target.new(MacDo::IdType::Gid, :any, '+')]
        allow uid: "root", to: :any
      end
      MacDo.format(rules).should eq("uid=1001>uid=0;gid=0>uid=0,gid=*,+gid=*;uid=0>any")
    end

    it "rejects bad rules" do
      {
        "uid=1001"              => /expected from>to/,
        "pid=1>uid=0"           => /uid=<id> or gid=<id>/,
        "uid=alice>uid=0"       => /invalid id "alice"/,
        "uid=1>"                => /at least one target/,
        "uid=1>uid"             => /expected \[flag\]type=id/,
        "uid=1>+uid=0"          => /only allowed for gid/,
        "uid=1>!gid=*"          => /only the \+ flag/,
        "uid=1>+ gid=3"         => /no space/,
        "uid=1>uid=0,uid=0"     => /appears twice/,
        "uid=1>uid=99999999999" => /invalid id/,
      }.each { |text, message| expect_raises(FreeBSD::MAC::InvalidError, message) { MacDo::Rule.parse(text) } }
      expect_raises(FreeBSD::MAC::InvalidError, /exactly one/) { MacDo.build { allow to: "uid=0" } }
    end
  end
end
