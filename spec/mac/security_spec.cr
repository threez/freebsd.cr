require "./spec_helper"

private alias SecBSDE = FreeBSD::MAC::BSDExtended

describe "FreeBSD::MAC::BSDExtended rule builder input (JAIL-17)" do
  it "refuses values that would add words or clauses to the rule text" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    bad = ["1 object uid 0", "a\tb", "a\nb", "x;y", "uid 0", "", "a b", "a\0b", "$(id)"]
    bad.each do |value|
      expect_raises(FreeBSD::MAC::InvalidError, /one word/) { SecBSDE::Rule.build { subject uid: value; mode :none } }
      expect_raises(FreeBSD::MAC::InvalidError, /one word/) { SecBSDE::Rule.build { subject gid: value; mode :none } }
      expect_raises(FreeBSD::MAC::InvalidError, /one word/) { SecBSDE::Rule.build { object uid: value; mode :none } }
      expect_raises(FreeBSD::MAC::InvalidError, /one word/) { SecBSDE::Rule.build { object filesys: value; mode :none } }
    end
  end

  it "refuses mode and type letters outside their alphabets" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    ["rw x", "r\nobject", "rz", "", "r;w"].each do |letters|
      expect_raises(FreeBSD::MAC::InvalidError, /mode letters/) { SecBSDE::Rule.build { mode letters } }
    end
    ["rd mode a", "r\td", "z", "", "r;"].each do |letters|
      expect_raises(FreeBSD::MAC::InvalidError, /type letters/) { SecBSDE::Rule.build { object type: letters; mode :none } }
    end
  end

  it "keeps accepting ordinary rules" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% end %}
    rule = SecBSDE::Rule.build do
      subject uid: 1001...2000, gid: "wheel", jail: 3
      object uid: 0, filesys: "/usr/local/etc", type: "rd", suid: false
      mode "rsx"
    end
    rule.to_s.should end_with("mode rsx")
    SecBSDE::Rule.build { mode "n" }.to_s.should eq("subject object mode n")
  end
end
