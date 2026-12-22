require "./api"

module FreeBSD::Services::Switch
  # What the service may do: the bridge, how taps are tagged, which owner and
  # tap names are valid, how many taps may exist. Pure checks, no I/O. The
  # default `Policy.new` has no bridge and denies everything.
  class Policy
    getter bridge : String?
    getter address : String?
    getter description_prefix : String
    getter owner : Regex
    getter tap : Regex
    getter max_taps : Int32
    getter modules : Array(String)
    getter sysctls : Hash(String, Int32)

    BRIDGE_NAME = /\A[A-Za-z][A-Za-z0-9_]{0,14}\z/

    # *bridge*: the bridge interface (created by `prepare` when missing; up
    # to 15 characters), *address*: `"10.77.0.1/24"` or nil.
    # *description_prefix*: a tap of owner `x` carries `"#{prefix}x"`.
    # *owner*: the pattern owner names must match entirely. *tap*: the tap
    # names that are accepted. *modules* and *sysctls*: what `prepare` loads
    # and sets (names are checked as plain words).
    def initialize(@bridge : String? = nil, @address : String? = nil, @description_prefix : String = "",
                   @owner : Regex = /\A\z/, @tap : Regex = /\Atap\d+\z/, @max_taps : Int32 = 0,
                   @modules : Array(String) = [] of String, @sysctls : Hash(String, Int32) = {} of String => Int32)
      if name = @bridge
        raise ArgumentError.new("invalid bridge #{name.inspect}") unless BRIDGE_NAME.matches?(name)
      end
      raise ArgumentError.new("negative max_taps") if @max_taps < 0
      raise ArgumentError.new("description_prefix has a control character") if @description_prefix.each_char.any?(&.ascii_control?)
      @modules.each { |mod| raise ArgumentError.new("invalid module #{mod.inspect}") unless mod.matches?(/\A[A-Za-z0-9_]+\z/) }
      @sysctls.each_key { |key| raise ArgumentError.new("invalid sysctl #{key.inspect}") unless key.matches?(/\A[A-Za-z0-9_.]+\z/) }
    end

    # The bridge name, `Denied("unconfigured")` without one.
    def bridge! : String
      @bridge || raise Api::Denied.new(reason: "unconfigured")
    end

    # *name* as an owner: matches `owner` entirely (and is not empty).
    def owner!(name : String) : String
      raise Api::Invalid.new(reason: "owner") if name.empty? || name.bytesize > 64 || !whole?(@owner, name)
      name
    end

    # *name* as a tap: matches `tap` entirely.
    def tap!(name : String) : String
      raise Api::Invalid.new(reason: "tap") unless name.bytesize <= 15 && whole?(@tap, name)
      name
    end

    # The description a tap of *owner* carries.
    def description(owner : String) : String
      "#{@description_prefix}#{owner}"
    end

    private def whole?(pattern : Regex, text : String) : Bool
      match = pattern.match(text)
      !match.nil? && match.begin == 0 && match.end == text.size
    end
  end
end
