module FreeBSD::Audit
  # An audit event from audit_event(5): number, name (`AUE_execve`),
  # description (`execve(2)`) and the classes it belongs to.
  record EventInfo, number : UInt16, name : String, description : String, classes : Array(String)

  # An audit class from audit_class(5): its mask bit, short name (`ex`)
  # and description (`exec`).
  record EventClass, mask : UInt32, name : String, description : String

  # Where audit_event(5) and audit_class(5) are read from.
  EVENT_FILE = "/etc/security/audit_event"
  CLASS_FILE = "/etc/security/audit_class"

  @@events : Hash(UInt16, EventInfo)? = nil
  @@classes : Array(EventClass)? = nil
  @@database_lock = Mutex.new

  # Every event in audit_event(5), by number (empty when the file is
  # missing).
  def self.events : Hash(UInt16, EventInfo)
    @@database_lock.synchronize { @@events ||= parse_events(read_database(EVENT_FILE)) }
  end

  # Every class in audit_class(5).
  def self.event_classes : Array(EventClass)
    @@database_lock.synchronize { @@classes ||= parse_classes(read_database(CLASS_FILE)) }
  end

  def self.event_info(number : Int) : EventInfo?
    events[number.to_u16]?
  end

  # By name, with or without the `AUE_` prefix (`"AUE_execve"`, `"execve"`).
  def self.event_info?(name : String) : EventInfo?
    full = (name.upcase.starts_with?("AUE_") ? name : "AUE_#{name}").upcase
    events.each_value.find { |info| info.name.upcase == full }
  end

  def self.event_class?(name : String) : EventClass?
    event_classes.find { |entry| entry.name == name }
  end

  # The event's description as praudit(1) shows it (`execve(2)`), or the
  # number when it is not in audit_event(5).
  def self.event_label(number : Int) : String
    event_info(number).try(&.description) || number.to_s
  end

  # An audit_control(5)-style flag list as success and failure masks:
  # `"lo,ex"` (both), `"+fw"` (success only), `"-fr"` (failure only),
  # `"^ex"` (remove), `"all"`. Raises `InvalidArgumentError` for an
  # unknown class.
  def self.class_mask(flags : String | Enumerable(String)) : {UInt32, UInt32}
    success = 0_u32
    failure = 0_u32
    names = flags.is_a?(String) ? flags.split(',') : flags
    names.each do |raw|
      flag = raw.strip
      next if flag.empty?
      prefix = flag[0].in?('+', '-', '^') ? flag[0] : nil
      prefix = flag[0, 2] == "^+" || flag[0, 2] == "^-" ? flag[0, 2] : prefix
      name = prefix ? flag[prefix.to_s.size..] : flag
      mask = event_class?(name).try(&.mask) ||
             raise InvalidArgumentError.new("unknown audit class #{name.inspect} (see #{CLASS_FILE})")
      success, failure = apply_class_flag(prefix, mask, success, failure)
    end
    {success, failure}
  end

  private def self.apply_class_flag(prefix, mask : UInt32, success : UInt32, failure : UInt32) : {UInt32, UInt32}
    case prefix
    when '+'  then {success | mask, failure}
    when '-'  then {success, failure | mask}
    when '^'  then {success & ~mask, failure & ~mask}
    when "^+" then {success & ~mask, failure}
    when "^-" then {success, failure & ~mask}
    else           {success | mask, failure | mask}
    end
  end

  # The class names of a mask (`0x40001000` → `["lo", "ex"]`).
  def self.class_names(mask : UInt32) : Array(String)
    return ["all"] if mask == UInt32::MAX
    event_classes.select { |entry| entry.mask != 0 && entry.mask != UInt32::MAX && mask & entry.mask == entry.mask }.map(&.name)
  end

  # :nodoc:
  def self.parse_events(text : String) : Hash(UInt16, EventInfo)
    events = {} of UInt16 => EventInfo
    text.each_line do |line|
      next if line.starts_with?('#') || line.blank?
      number, name, description, classes = line.chomp.split(':', 4) + [""] * 3
      value = number.to_u16? || next
      events[value] = EventInfo.new(value, name, description, classes.split(',').map(&.strip).reject(&.empty?))
    end
    events
  end

  # :nodoc:
  def self.parse_classes(text : String) : Array(EventClass)
    text.each_line.compact_map do |line|
      next if line.starts_with?('#') || line.blank?
      mask, name, description = line.chomp.split(':', 3) + [""] * 2
      value = (mask.starts_with?("0x") ? mask[2..].to_u32?(16) : mask.to_u32?) || next
      EventClass.new(value, name, description)
    end.to_a
  end

  private def self.read_database(path : String) : String
    File.read(path)
  rescue File::Error
    ""
  end
end
