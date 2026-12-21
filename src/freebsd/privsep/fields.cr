require "../nvlist"
require "./errors"

module FreeBSD::Privsep
  # Include in a record to make it an rpc argument, return value, event or
  # error field type. Like `NVList::Serializable`, but with the types of
  # `Codec.write`/`Codec.read`: signed integers, enums, `Time`, `Float64`,
  # `Array(T)`, `Hash(String, T)`, nested records and nilable versions.
  #
  # ```
  # record Entry, name : String, size : Int64, mtime : Time do
  #   include FreeBSD::Privsep::Fields
  # end
  # ```
  module Fields
    macro included
      def self.from_nvlist(pull : ::FreeBSD::NVList::PullParser) : self
        new(pull)
      end

      def initialize(pull : ::FreeBSD::NVList::PullParser)
        {% verbatim do %}
          {% for ivar in @type.instance_vars %}
            @{{ ivar.name }} = ::FreeBSD::Privsep::Codec.read(pull, {{ ivar.name.stringify }}, {{ ivar.type }})
          {% end %}
        {% end %}
      end

      def to_nvlist_fields(builder : ::FreeBSD::NVList::Builder) : Nil
        {% verbatim do %}
          {% for ivar in @type.instance_vars %}
            ::FreeBSD::Privsep::Codec.write(builder, {{ ivar.name.stringify }}, @{{ ivar.name }})
          {% end %}
        {% end %}
      end

      def to_nvlist(builder : ::FreeBSD::NVList::Builder, key : String) : Nil
        builder.nvlist(key) { |child| to_nvlist_fields(child) }
      end
    end
  end
end
