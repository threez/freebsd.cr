module FreeBSD::Rctl
  # The `kern.racct.*` sysctls that tune accounting and enforcement.
  # Reading them needs no privilege; changing them needs root. All but
  # `kern.racct.enable` (a boot tunable, see `Rctl.enabled?`) can be changed
  # at runtime.
  #
  # ```
  # settings = FreeBSD::Rctl.settings
  # settings.throttle_pct      # => 100
  # settings.throttle_max_time # => 2.seconds (2000 ticks at kern.hz=1000)
  #
  # FreeBSD::Rctl.configure do
  #   throttle_pct 50
  #   log_rate_limit 100
  # end
  # ```
  record Settings,
    # kern.racct.pcpu_threshold: processes using more %CPU than this can be
    # throttled.
    pcpu_threshold : UInt32,
    # kern.racct.rctl.log_rate_limit: `log` action messages per second.
    log_rate_limit : UInt32,
    # kern.racct.rctl.devctl_rate_limit: `devctl` action notifications per
    # second.
    devctl_rate_limit : UInt32,
    # kern.racct.rctl.throttle_min: shortest throttling sleep, in ticks
    # (`hz`).
    throttle_min : UInt32,
    # kern.racct.rctl.throttle_max: longest throttling sleep, in ticks.
    throttle_max : UInt32,
    # kern.racct.rctl.throttle_pct: throttling penalty for what a process
    # consumed, in percent.
    throttle_pct : UInt32,
    # kern.racct.rctl.throttle_pct2: throttling penalty for what its
    # container (user, login class, jail) consumed, in percent.
    throttle_pct2 : UInt32,
    # kern.racct.rctl.maxbufsize: the largest answer an rctl call may return,
    # in bytes.
    maxbufsize : UInt32,
    # kern.hz: clock ticks per second, the unit of the throttle durations.
    hz : Int32 do
    # `throttle_min` as a duration.
    def throttle_min_time : Time::Span
      ticks(throttle_min)
    end

    # `throttle_max` as a duration.
    def throttle_max_time : Time::Span
      ticks(throttle_max)
    end

    private def ticks(count : UInt32) : Time::Span
      (count.to_f / hz).seconds
    end
  end

  # The sysctl name of each writable setting.
  SETTINGS = {
    pcpu_threshold:    "kern.racct.pcpu_threshold",
    log_rate_limit:    "kern.racct.rctl.log_rate_limit",
    devctl_rate_limit: "kern.racct.rctl.devctl_rate_limit",
    throttle_min:      "kern.racct.rctl.throttle_min",
    throttle_max:      "kern.racct.rctl.throttle_max",
    throttle_pct:      "kern.racct.rctl.throttle_pct",
    throttle_pct2:     "kern.racct.rctl.throttle_pct2",
    maxbufsize:        "kern.racct.rctl.maxbufsize",
  }

  # The current settings. Raises `NotEnabledError` when the kernel has no
  # RACCT (the sysctls are missing).
  def self.settings : Settings
    Settings.new(
      pcpu_threshold: sysctl_uint(SETTINGS[:pcpu_threshold]),
      log_rate_limit: sysctl_uint(SETTINGS[:log_rate_limit]),
      devctl_rate_limit: sysctl_uint(SETTINGS[:devctl_rate_limit]),
      throttle_min: sysctl_uint(SETTINGS[:throttle_min]),
      throttle_max: sysctl_uint(SETTINGS[:throttle_max]),
      throttle_pct: sysctl_uint(SETTINGS[:throttle_pct]),
      throttle_pct2: sysctl_uint(SETTINGS[:throttle_pct2]),
      maxbufsize: sysctl_uint(SETTINGS[:maxbufsize]),
      hz: sysctl_uint("kern.hz").to_i32,
    )
  end

  # The block of `Rctl.configure`: one method per writable setting (see
  # `Settings` for their meaning and units).
  class Configuration
    getter changes = {} of String => UInt32

    {% for name, sysctl in SETTINGS %}
      # Sets `{{ sysctl.id }}`.
      def {{ name.id }}(value : Int) : self
        raise ArgumentError.new("{{ name.id }} must be 0..#{UInt32::MAX}: #{value}") unless 0 <= value <= UInt32::MAX
        @changes[{{ sysctl }}] = value.to_u32
        self
      end
    {% end %}

    # A throttle duration in ticks, from a `Time::Span` and `hz`.
    def throttle_min(time : Time::Span) : self
      throttle_min(Rctl.span_to_ticks(time))
    end

    # :ditto:
    def throttle_max(time : Time::Span) : self
      throttle_max(Rctl.span_to_ticks(time))
    end
  end

  # Changes the settings given in the block (root only) and returns the new
  # `Settings`. When the kernel refuses one, the ones already changed are set
  # back.
  #
  # ```
  # FreeBSD::Rctl.configure do
  #   throttle_max 500.milliseconds # or ticks: throttle_max 500
  #   throttle_pct 50
  #   devctl_rate_limit 100
  # end
  # ```
  def self.configure(&) : Settings
    config = Configuration.new
    with config yield config
    previous = {} of String => UInt32
    begin
      config.changes.each do |name, value|
        old = sysctl_uint(name)
        sysctl_set_uint(name, value)
        previous[name] = old
      end
    rescue ex
      previous.each { |name, value| sysctl_set_uint(name, value) rescue nil }
      raise ex
    end
    settings
  end

  # :nodoc:
  def self.span_to_ticks(time : Time::Span) : Int64
    (time.total_seconds * sysctl_uint("kern.hz")).round.to_i64
  end

  # Reads an unsigned integer sysctl of 1, 2, 4 or 8 bytes.
  private def self.sysctl_uint(name : String) : UInt32
    {% if flag?(:freebsd) %}
      value = 0_u64
      size = LibC::SizeT.new(sizeof(UInt64))
      if LibC.sysctlbyname(name, pointerof(value).as(Void*), pointerof(size), nil, 0) != 0
        errno = Errno.value
        raise NotEnabledError.new("sysctl", "sysctl #{name}: #{errno.message} (no RACCT in this kernel?)", errno) if errno.enoent?
        raise SystemError.new("sysctl", "sysctl #{name}: #{errno.message}", errno)
      end
      bytes = pointerof(value).as(UInt8*)
      case size
      when 1 then bytes.value.to_u32
      when 2 then bytes.as(UInt16*).value.to_u32
      when 4 then bytes.as(UInt32*).value
      else        value.to_u32!
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  private def self.sysctl_set_uint(name : String, value : UInt32) : Nil
    {% if flag?(:freebsd) %}
      if LibC.sysctlbyname(name, nil, nil, pointerof(value).as(Void*), sizeof(UInt32)) != 0
        errno = Errno.value
        message = "sysctl #{name}=#{value}: #{errno.message}"
        raise PermissionError.new("sysctl", message, errno) if errno.eperm?
        raise InvalidRuleError.new("sysctl", message, errno) if errno.einval?
        raise SystemError.new("sysctl", message, errno)
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
