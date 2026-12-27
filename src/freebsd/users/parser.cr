module FreeBSD::Users
  # Pure parsers for the text formats, usable on any string (a file read
  # from a mounted disk, a fixture).
  module Parser
    # Rows of a master.passwd(5) file (ten fields). Blank lines, comments
    # and NIS `+` / `-` compat entries are skipped.
    def self.master(text : String) : Array(User)
      users = [] of User
      each_line(text) do |line, number|
        f = line.split(':', remove_empty: false)
        raise bad("master.passwd", number, line, "expected 10 fields, got #{f.size}") unless f.size == 10
        users << User.new(f[0], f[1], id(f[2], "master.passwd", number, line), id(f[3], "master.passwd", number, line),
          f[4], time(f[5], "master.passwd", number, line), time(f[6], "master.passwd", number, line), f[7], f[8], f[9])
      end
      users
    end

    # Rows of a passwd(5) file (seven fields), for a root without a
    # readable master.passwd. The password is whatever the file says
    # (`*` after pwd_mkdb), the class, change and expire are empty.
    def self.passwd(text : String) : Array(User)
      users = [] of User
      each_line(text) do |line, number|
        f = line.split(':', remove_empty: false)
        raise bad("passwd", number, line, "expected 7 fields, got #{f.size}") unless f.size == 7
        users << User.new(f[0], f[1], id(f[2], "passwd", number, line), id(f[3], "passwd", number, line),
          "", 0_i64, 0_i64, f[4], f[5], f[6])
      end
      users
    end

    # Rows of a group(5) file (four fields).
    def self.group(text : String) : Array(Group)
      groups = [] of Group
      each_line(text) do |line, number|
        f = line.split(':', remove_empty: false)
        raise bad("group", number, line, "expected 4 fields, got #{f.size}") unless f.size == 4
        members = f[3].split(',').map(&.strip).reject(&.empty?)
        groups << Group.new(f[0], f[1], id(f[2], "group", number, line), members)
      end
      groups
    end

    private def self.each_line(text : String, &)
      text.each_line.with_index(1) do |line, number|
        next if line.empty? || line.starts_with?('#') || line.starts_with?('+') || line.starts_with?('-')
        yield line, number
      end
    end

    private def self.id(text : String, file : String, number : Int32, line : String) : UInt32
      value = text.to_u32?
      raise bad(file, number, line, "bad id #{text.inspect}") unless value && value != UInt32::MAX
      value
    end

    # An empty field means 0, as for passwd(5).
    private def self.time(text : String, file : String, number : Int32, line : String) : Int64
      return 0_i64 if text.empty?
      text.to_i64? || raise bad(file, number, line, "bad time #{text.inspect}")
    end

    private def self.bad(file : String, number : Int32, line : String, reason : String) : InvalidError
      InvalidError.new("parse", "#{file} line #{number}: #{reason}: #{line.partition(':')[0].inspect}…")
    end
  end
end
