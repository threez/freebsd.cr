require "./errors"
require "../nvlist"

module FreeBSD::Privsep
  # Raised when a request asks for more than a limit allows (`Allow#narrow!`
  # with `strict`, `Allow#check!`).
  class NotCapableError < Error
  end

  # An allow-list that can only get smaller: the building block of
  # casper-style *limits* of a service (`cap_limit_set(3)`).
  #
  # A service starts `Allow.unrestricted` (everything is allowed). A limit
  # is applied with `#narrow!`: the list becomes the intersection of what it
  # was and what was asked for, so a limit can never be lifted or widened,
  # neither by a later call nor by a compromised client — there is no way to
  # add a value, by design. An empty list allows nothing (it **fails
  # closed**: "no names allowed" never means "all names allowed").
  #
  # ```
  # allow = FreeBSD::Privsep::Allow(String).unrestricted
  # allow.allows?("anything") # => true
  # allow.narrow!(["a", "b"])
  # allow.allows?("a")        # => true
  # allow.narrow!(["a"])      # strict: ["a"] ⊆ ["a", "b"]
  # allow.allows?("b")        # => false
  # allow.narrow!(["a", "c"]) # raises NotCapableError: "c" is outside the limit
  # ```
  #
  # **Convention for a service's `limit` rpc** (what casper services do with
  # `cap_limit_set`): the service declares
  #
  # ```
  # FreeBSD::Privsep.service Zones do
  #   rpc limit(names : FreeBSD::Privsep::NameList)
  #   rpc read_zone(name : String), returns: String
  #   error NotCapable, what : String
  # end
  # ```
  #
  # and its handler keeps one `Allow` per connection (the factory of a
  # `Daemon` builds one handler per client; in a graph the edge is the
  # client):
  #
  # ```
  # class ZonesHandler < Zones::Handler
  #   @names = FreeBSD::Privsep::Allow(String).unrestricted
  #
  #   def limit(names : FreeBSD::Privsep::NameList) : Nil
  #     @names.narrow!(names.names)
  #   rescue ex : FreeBSD::Privsep::NotCapableError
  #     raise Zones::NotCapable.new(what: ex.message || "limit")
  #   end
  #
  #   def read_zone(name : String) : String
  #     @names.check!(name)
  #     # ...
  #   end
  # end
  # ```
  #
  # Rules of the convention: `limit` may be called any number of times and
  # only ever narrows; every rpc that acts on a named thing calls `check!`
  # (or `allows?`) first; a refused value is an error the client sees
  # (`NotCapable`), never a silent no-op; a limit applies to the connection
  # it was set on (it dies with it).
  class Allow(T)
    @set : Set(T)?

    # No restriction yet: allows every value until narrowed.
    def self.unrestricted : self
      new(nil)
    end

    # Allows exactly `values` (and nothing at all when empty).
    def self.of(values : Enumerable(T)) : self
      new(values.to_set)
    end

    # Allows nothing.
    def self.none : self
      new(Set(T).new)
    end

    # :nodoc:
    def initialize(@set : Set(T)?)
    end

    # True once a limit was applied (`#narrow!` or built with `of`/`none`).
    def restricted? : Bool
      !@set.nil?
    end

    # True when a limit is in place and it allows nothing.
    def empty? : Bool
      !!@set.try(&.empty?)
    end

    # Number of allowed values, `nil` while unrestricted.
    def size : Int32?
      @set.try(&.size)
    end

    # The allowed values, `nil` while unrestricted.
    def to_a : Array(T)?
      @set.try(&.to_a)
    end

    # Whether `value` is allowed. An empty limit allows nothing.
    def allows?(value : T) : Bool
      set = @set
      set.nil? || set.includes?(value)
    end

    # Whether every value of `values` is allowed.
    def allows_all?(values : Enumerable(T)) : Bool
      values.all? { |value| allows?(value) }
    end

    # Raises `NotCapableError` unless `value` is allowed.
    def check!(value : T) : Nil
      raise NotCapableError.new("#{value.inspect} is outside the limit") unless allows?(value)
    end

    # A new list holding what both this and `values` allow (an unrestricted
    # list becomes `values`). Never wider than either.
    def narrow(values : Enumerable(T)) : self
      wanted = values.to_set
      set = @set
      self.class.new(set ? set & wanted : wanted)
    end

    # Narrow this list in place (see `#narrow`). With `strict` (the default),
    # values that are not already allowed are an error — the request widens
    # the limit, like `cap_limit_set` answering `ENOTCAPABLE` — and nothing
    # changes. Without it they are silently dropped.
    def narrow!(values : Enumerable(T), *, strict : Bool = true) : self
      wanted = values.to_set
      if strict && (set = @set)
        extra = wanted - set
        unless extra.empty?
          raise NotCapableError.new("#{extra.first.inspect} is outside the limit")
        end
      end
      @set = narrow(wanted).@set
      self
    end

    # An independent copy with the same limit.
    def dup : self
      self.class.new(@set.try(&.dup))
    end
  end

  # A list of names as an rpc argument (`rpc limit(names : NameList)`):
  # `Array(String)` is not a wire type of its own, this record carries one
  # as a libnv string array. An empty list is sent as no array at all (libnv
  # has no empty arrays) and read back as empty.
  struct NameList
    getter names : Array(String)

    def initialize(@names : Array(String))
    end

    def initialize(pull : ::FreeBSD::NVList::PullParser)
      @names = pull.exists?("names") ? pull.read_string_array("names") : [] of String
    end

    # :nodoc:
    def to_nvlist_fields(builder : ::FreeBSD::NVList::Builder) : Nil
      builder.string_array("names", @names) unless @names.empty?
    end

    # :nodoc:
    def to_nvlist(builder : ::FreeBSD::NVList::Builder, key : String) : Nil
      builder.nvlist(key) { |child| to_nvlist_fields(child) }
    end
  end

  # Like `NameList`, for numbers (uids, ports, ids).
  struct NumberList
    getter numbers : Array(UInt64)

    def initialize(@numbers : Array(UInt64))
    end

    def initialize(pull : ::FreeBSD::NVList::PullParser)
      @numbers = pull.exists?("numbers") ? pull.read_number_array("numbers") : [] of UInt64
    end

    # :nodoc:
    def to_nvlist_fields(builder : ::FreeBSD::NVList::Builder) : Nil
      builder.number_array("numbers", @numbers) unless @numbers.empty?
    end

    # :nodoc:
    def to_nvlist(builder : ::FreeBSD::NVList::Builder, key : String) : Nil
      builder.nvlist(key) { |child| to_nvlist_fields(child) }
    end
  end
end
