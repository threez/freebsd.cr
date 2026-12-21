require "../devd"
require "../rctl"

module FreeBSD::Devd
  # An rctl rule with the `devctl` action that matched (kern_rctl.c sends
  # `!system=RCTL subsystem=rule type=matched rule=… pid=… ruid=…
  # jail=…`). The kernel reports each rule once per process, rate-limited
  # by `kern.racct.rctl.devctl_rate_limit`.
  #
  # ```
  # devd = FreeBSD::Devd.open
  # FreeBSD::Rctl.add(FreeBSD::Rctl.jail("build"), :memoryuse, "2g", :devctl)
  # devd.each_rctl do |violation|
  #   puts "#{violation.pid} (jail #{violation.jail}) hit #{violation.rule}"
  # end
  # ```
  record RctlEvent,
    # The rule as the kernel prints it (`process:4242:memoryuse:devctl=…`).
    rule : Rctl::Rule,
    # The process that exceeded it.
    pid : Int32,
    # Its real user id.
    ruid : UInt32,
    # The name of its jail's racct (`"0"` for the host).
    jail : String,
    event : Event do
    # Builds one from a devd event; nil unless it is an rctl match.
    def self.from(event : Event) : RctlEvent?
      return unless event.notify? && event.system == "RCTL" && event.type == "matched"
      rule_text = event["rule"]? || return
      rule = Rctl::Rule.parse(rule_text) rescue return
      pid = event["pid"]?.try(&.to_i32?) || return
      ruid = event["ruid"]?.try(&.to_u32?) || return
      new(rule, pid, ruid, event["jail"]? || "", event)
    end

    # The resource the rule limits.
    def resource : Rctl::Resource
      rule.resource
    end

    # True when the process runs on the host (not in a jail).
    def host? : Bool
      jail == "0"
    end
  end

  struct Event
    # This event as an rctl match, or nil (see `RctlEvent`).
    def rctl : RctlEvent?
      RctlEvent.from(self)
    end
  end

  class Connection
    # The next rctl `devctl` match, or nil when none arrives within
    # `timeout` (or the connection closed).
    def receive_rctl(timeout : Time::Span? = nil) : RctlEvent?
      deadline = timeout.try { |span| Time.instant + span }
      loop do
        left = deadline.try { |time| time - Time.instant }
        return if left && left <= Time::Span.zero
        event = wait_for(system: "RCTL", type: "matched", timeout: left) || return
        if match = event.rctl
          return match
        end
      end
    end

    # Yields every rctl `devctl` match until the connection closes (or the
    # block breaks).
    def each_rctl(& : RctlEvent ->) : Nil
      each(system: "RCTL", type: "matched") do |event|
        if match = event.rctl
          yield match
        end
      end
    end
  end
end
