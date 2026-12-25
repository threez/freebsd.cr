require "./spec_helper"

private alias Conf = FreeBSD::PF::Conf

describe FreeBSD::PF::Conf do
  it "splits pf.conf into statements like pfctl's lexer" do
    text = <<-CONF
      # a comment \\
      pass in all
      ext = "em0"
      nat = "x"
      table <bad> persist { 10.0.0.1, \\
        10.0.0.2 }
      set skip on lo0
      no nat on $ext from any
      anchor "web" {
        block in # } not a brace
      }
      pass in proto tcp to port { 80
        443 }
      include "/etc/pf.more"
      ether anchor foo in
      CONF
    conf = Conf.new(text)
    conf.statements.map(&.words.first).should eq(%w[ext nat table set no anchor pass include ether])
    conf.statements.map(&.section).should eq([nil, nil, nil, Conf::Section::Options, Conf::Section::Translation,
                                              Conf::Section::Filter, Conf::Section::Filter, nil, Conf::Section::Ether])
    conf.statements.last.called(Conf::Call::Ether).should eq("foo")
    expect_raises(FreeBSD::PF::InvalidError, "quote") { Conf.new("anchor \"x\n") }
    expect_raises(FreeBSD::PF::InvalidError, "block") { Conf.new("anchor \"x\" {\npass\n") }
  end

  it "adds the anchor calls where pf.conf's order allows them" do
    Conf.new("").with_anchor("app").text.should eq(%(nat-anchor "app"\nrdr-anchor "app"\nbinat-anchor "app"\nanchor "app"\n))

    text = <<-CONF
      set skip on lo0
      nat on em0 from 10.0.0.0/8 to any -> (em0) # NAT

      # filter
      block in
      pass out
      CONF
    changed = Conf.new(text).with_anchor("app")
    changed.text.should eq(<<-CONF + "\n")
      set skip on lo0
      nat on em0 from 10.0.0.0/8 to any -> (em0) # NAT
      nat-anchor "app"
      rdr-anchor "app"
      binat-anchor "app"

      # filter
      block in
      pass out
      anchor "app"
      CONF
    changed.missing("app").should be_empty
    changed.with_anchor("app").text.should eq(changed.text)
  end

  it "puts them before the first rule or include when nothing comes earlier" do
    rdr = [Conf::Call::Rdr]
    Conf.new("ext = \"em0\"\npass in\n").with_anchor("a", rdr).text.should eq("ext = \"em0\"\nrdr-anchor \"a\"\npass in\n")
    Conf.new("include \"/x\"\npass in\n").with_anchor("a", rdr).text.should eq("rdr-anchor \"a\"\ninclude \"/x\"\npass in\n")
    Conf.new("set skip on lo0\nscrub in\npass\n").with_anchor("a", [Conf::Call::Ether]).text
      .should eq("set skip on lo0\nether anchor \"a\"\nscrub in\npass\n")
  end

  it "recognises the calls that are there, also through a wildcard one level up" do
    all = Conf::DEFAULT_CALLS
    Conf.new("anchor app\nanchor \"other\"\n").missing("app").should eq(all - [Conf::Call::Filter])
    Conf.new("anchor \"*\"\n").missing("app").should eq(all - [Conf::Call::Filter])
    Conf.new("anchor \"app/*\"\n").missing("app/web").should eq(all - [Conf::Call::Filter])
    Conf.new("anchor \"app/*\"\n").missing("app").should eq(all)
    Conf.new("anchor \"app/*\"\n").missing("app/web/x").should eq(all)
    Conf.new("# anchor \"app\"\n").missing("app").should eq(all)
    Conf.new("anchor \"x\" {\n  anchor \"app\"\n}\n").missing("app").should eq(all)
  end

  it "refuses anchor names that cannot be quoted" do
    ["a\"b", "a\nb", "$x", "../x", "", "a\\"].each do |name|
      expect_raises(FreeBSD::PF::InvalidError) { Conf.new("").with_anchor(name) }
    end
  end

  it "edits, checks and loads a file, and leaves it alone when pfctl refuses it (root)" do
    pending!("requires root") unless PF_ROOT
    pending!("the main rule set is not empty; not touching it") unless FreeBSD::PF.rules("").empty?
    path = File.tempname("crpf", ".conf")
    begin
      expect_raises(FreeBSD::PF::NotFoundError) { Conf.ensure_anchor("app", path: path) }
      File.write(path, "set skip on lo0\nnat on lo0 from 10.0.0.0/8 to any -> (lo0)\npass\n", perm: 0o600)
      Conf.ensure_anchor(PF_TEST_ANCHOR, path: path).should be_true
      File.info(path).permissions.value.should eq(0o600)
      FreeBSD::PF.anchor_called?(PF_TEST_ANCHOR).should be_true
      FreeBSD::PF.rules("").compact_map(&.anchor_call).size.should eq(4)
      Conf.ensure_anchor(PF_TEST_ANCHOR, path: path).should be_false

      bad = "pass bogus\n"
      File.write(path, bad)
      expect_raises(FreeBSD::PF::InvalidError, "syntax error") { Conf.ensure_anchor("app", path: path) }
      File.read(path).should eq(bad)
    ensure
      FreeBSD::PF.flush("", main: true)
      pfcmd("pfctl", "-F", "Reset") rescue nil
      File.delete?(path)
    end
  end
end
