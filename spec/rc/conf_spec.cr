require "./spec_helper"

private alias Conf = FreeBSD::RC::Conf

describe FreeBSD::RC::Conf do
  describe ".parse" do
    it "reads quoted, single quoted, bare and appended values" do
      text = <<-RC
        # comment
        a="one two"   # trailing
        b='it is $b'
        c=bare
        d="x"
        d+="y"
        export e="1"
        f="with \\"quote\\" and \\$dollar and \\\\ and \\`tick\\`"
        RC
      vars = Conf.parse(text).each_with_object({} of String => String) do |item, hash|
        hash[item.name] = item.append? ? (hash[item.name]? || "") + item.value : item.value
      end
      vars["a"].should eq("one two")
      vars["b"].should eq("it is $b")
      vars["c"].should eq("bare")
      vars["d"].should eq("xy")
      vars["e"].should eq("1")
      vars["f"].should eq(%(with "quote" and $dollar and \\ and `tick`))
    end

    it "never evaluates anything" do
      text = %(a="$(echo hi)"\nb=`id`\nc="$HOME"\nif true; then d=1; fi\ne="ok" || f=1\n)
      vars = Conf.parse(text).map { |item| {item.name, item.value} }.to_h
      vars["a"].should eq("$(echo hi)")
      vars["c"].should eq("$HOME")
      vars.has_key?("d").should be_false
      vars.has_key?("e").should be_false
      vars.has_key?("f").should be_false
    end

    it "reads quoted values over several lines and skips unterminated quotes" do
      Conf.parse(%(a="one\ntwo"\nb=2\n)).map { |item| {item.name, item.value} }
        .should eq([{"a", "one\ntwo"}, {"b", "2"}])
      Conf.parse(%(a="open\nb=2\n)).map(&.name).should eq(["b"])
    end

    it "is unicode safe" do
      Conf.parse(%(a="grüße"\nb="ok"\n)).map(&.value).should eq(["grüße", "ok"])
    end
  end

  describe ".quote" do
    it "escapes like sysrc" do
      Conf.quote(%(a "b" $c `d` \\e)).should eq(%("a \\"b\\" \\$c \\`d\\` \\\\e"))
      Conf.quote("").should eq(%(""))
    end
  end

  describe ".set / .get / .delete" do
    it "creates the file and only reports real changes" do
      with_rc_root do |root|
        Conf.get("sshd_enable", root: root).should be_nil
        Conf.set("sshd_enable", "YES", root: root).should be_true
        Conf.set("sshd_enable", "YES", root: root).should be_false
        File.read("#{root}/etc/rc.conf").should eq(%(sshd_enable="YES"\n))
        Conf.get("sshd_enable", root: root).should eq("YES")
        Conf.set("sshd_enable", "NO", root: root).should be_true
        Conf.get("sshd_enable", root: root).should eq("NO")
      end
    end

    it "keeps other lines, comments and the file mode" do
      with_rc_root do |root|
        path = put(root, "/etc/rc.conf", "# host\nhostname=\"a\"\nsshd_enable=\"NO\" # off\n\n# end\nkeep='x'")
        File.chmod(path, 0o600)
        Conf.set("sshd_enable", "YES", root: root).should be_true
        File.read(path).should eq("# host\nhostname=\"a\"\nsshd_enable=\"YES\"\n\n# end\nkeep='x'")
        File.info(path).permissions.value.should eq(0o600)
        Conf.set("new_var", "1", root: root).should be_true
        File.read(path).should end_with("keep='x'\nnew_var=\"1\"\n")
      end
    end

    it "does not touch the file when nothing changes" do
      with_rc_root do |root|
        path = put(root, "/etc/rc.conf", "a=1\n")
        File.utime(Time.utc(2020, 1, 1), Time.utc(2020, 1, 1), path)
        Conf.set("a", "1", root: root).should be_false
        File.info(path).modification_time.should eq(Time.utc(2020, 1, 1))
        File.read(path).should eq("a=1\n")
      end
    end

    it "round-trips awkward values" do
      with_rc_root do |root|
        ["", "a b", %(q"uote), "$HOME", "`id`", "back\\slash", "multi\nline", "grüße", "it's", "x # y"].each do |value|
          Conf.set("v", value, root: root)
          Conf.get("v", root: root).should eq(value)
        end
      end
    end

    it "collapses appended assignments into one" do
      with_rc_root do |root|
        path = put(root, "/etc/rc.conf", "x=\"a\"\nflags=\"-a\"\nflags+=\" -b\"\n")
        Conf.get("flags", root: root).should eq("-a -b")
        Conf.set("flags", "-a -b", root: root).should be_false
        Conf.set("flags", "-c", root: root).should be_true
        File.read(path).should eq("x=\"a\"\nflags=\"-c\"\n")
      end
    end

    it "writes rc.conf.d files for a service and creates the directory" do
      with_rc_root do |root|
        Conf.set("unbound_flags", "-v", root: root, service: "unbound").should be_true
        File.read("#{root}/etc/rc.conf.d/unbound").should eq(%(unbound_flags="-v"\n))
        Conf.delete("unbound_flags", root: root, service: "unbound").should be_true
        File.read("#{root}/etc/rc.conf.d/unbound").should eq("")
        Conf.delete("unbound_flags", root: root, service: "unbound").should be_false
      end
    end

    it "deletes every assignment and reports whether it did" do
      with_rc_root do |root|
        path = put(root, "/etc/rc.conf", "a=1\nb=2\na=3\n# a=4\n")
        Conf.delete("a", root: root).should be_true
        File.read(path).should eq("b=2\n# a=4\n")
        Conf.delete("a", root: root).should be_false
        Conf.delete("a", file: "/etc/missing", root: root).should be_false
      end
    end

    it "supports another file name" do
      with_rc_root do |root|
        Conf.set("a", "1", file: "/etc/rc.conf.local", root: root)
        File.exists?("#{root}/etc/rc.conf.local").should be_true
        Conf.get("a", file: "/etc/rc.conf.local", root: root).should eq("1")
        Conf.get("a", root: root).should be_nil
      end
    end

    it "rejects bad names" do
      with_rc_root do |root|
        expect_raises(FreeBSD::RC::InvalidNameError) { Conf.set("a b", "1", root: root) }
        expect_raises(FreeBSD::RC::InvalidNameError) { Conf.get("a=1", root: root) }
        expect_raises(FreeBSD::RC::InvalidNameError) { Conf.set("a", "1", root: root, service: "../x") }
        expect_raises(FreeBSD::RC::InvalidNameError) { Conf.set("a", "x\0y", root: root) }
      end
    end

    it "leaves no temporary files" do
      with_rc_root do |root|
        Conf.set("a", "1", root: root)
        Dir.children("#{root}/etc").should eq(["rc.conf"])
      end
    end
  end

  describe ".load / .enabled?" do
    it "layers defaults, rc.conf, rc.conf.local and rc.conf.d" do
      with_rc_root do |root|
        put(root, "/etc/defaults/rc.conf", %(rc_conf_files="/etc/rc.conf /etc/rc.conf.local"\nfoo_enable="NO"\nlocal_startup="${_localbase}/etc/rc.d"\nbar_enable="NO"\n))
        put(root, "/etc/rc.conf", %(foo_enable="YES"\n))
        put(root, "/etc/rc.conf.local", %(bar_enable="yes"\n))
        put(root, "/etc/rc.conf.d/baz", %(baz_enable="On"\n))
        put(root, "/usr/local/etc/rc.d/rc.conf.d/qux/10", %(qux_enable="1"\n))
        Conf.load(root)["foo_enable"].should eq("YES")
        Conf.enabled?("foo", root: root).should be_true
        Conf.enabled?("bar", root: root).should be_true
        Conf.enabled?("baz", root: root).should be_true
        Conf.enabled?("baz", root: root).should be_true
        Conf.enabled?("qux", root: root).should be_true
        Conf.enabled?("nope", root: root).should be_false
        Conf.load(root)["baz_enable"]?.should be_nil
      end
    end

    it "honours a changed rc_conf_files and name mangling" do
      with_rc_root do |root|
        put(root, "/etc/defaults/rc.conf", %(rc_conf_files="/etc/rc.conf"\n))
        put(root, "/etc/rc.conf", %(rc_conf_files="/etc/rc.conf /etc/other"\nmy_svc_enable="TRUE"\n))
        put(root, "/etc/other", %(x_y_enable="YES"\n))
        Conf.enabled?("my-svc", root: root).should be_true
        Conf.enabled?("x.y", root: root).should be_true
      end
    end

    it "treats only YES, TRUE, ON and 1 as enabled" do
      ["YES", "yes", "True", "ON", "1"].each { |value| Conf.truthy?(value).should be_true }
      ["NO", "", "0", "off", "maybe"].each { |value| Conf.truthy?(value).should be_false }
      Conf.truthy?(nil).should be_false
    end
  end
end
