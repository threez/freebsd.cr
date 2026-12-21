require "../nvlist"

module FreeBSD::Services
  # Converters for `NVList::Serializable` records that carry lists and maps
  # (`NVList::Serializable` itself decodes only scalars and nested records).
  # Use them with `@[FreeBSD::NVList::Field(converter: ...)]`.
  #
  # A list is a nested nvlist with the keys "0", "1", ...; a map is a nested
  # nvlist of name to string. Decoding is defensive: the number of entries is
  # bounded by `MAX_ITEMS` and a missing index or wrong type raises
  # `KeyError`/`ArgumentError`, which the privsep codec turns into a protocol
  # violation of the peer.
  module CloudWire
    MAX_ITEMS = 4096

    # `Array(String)`.
    module Strings
      def self.to_nvlist(value : Array(String), builder : ::FreeBSD::NVList::Builder, key : String) : Nil
        builder.nvlist(key) do |child|
          value.each_with_index { |item, index| child.string(index.to_s, item) }
        end
      end

      def self.from_nvlist(pull : ::FreeBSD::NVList::PullParser, key : String) : Array(String)
        list = pull.read_nvlist(key)
        CloudWire.check_count!(list.keys.size, key)
        Array(String).new(list.keys.size) { |index| list.read_string(index.to_s) }
      end
    end

    # `Hash(String, String)`.
    module StringMap
      def self.to_nvlist(value : Hash(String, String), builder : ::FreeBSD::NVList::Builder, key : String) : Nil
        builder.nvlist(key) do |child|
          value.each { |name, item| child.string(name, item) }
        end
      end

      def self.from_nvlist(pull : ::FreeBSD::NVList::PullParser, key : String) : Hash(String, String)
        map = pull.read_nvlist(key)
        names = map.keys
        CloudWire.check_count!(names.size, key)
        result = {} of String => String
        names.each { |name| result[name] = map.read_string(name) }
        result
      end
    end

    # `Array(T)` of `NVList::Serializable` records, as `ListOf(Record)`.
    class ListOf(T)
      def self.to_nvlist(value : Array(T), builder : ::FreeBSD::NVList::Builder, key : String) : Nil
        builder.nvlist(key) do |child|
          value.each_with_index { |item, index| item.to_nvlist(child, index.to_s) }
        end
      end

      def self.from_nvlist(pull : ::FreeBSD::NVList::PullParser, key : String) : Array(T)
        list = pull.read_nvlist(key)
        count = list.keys.size
        CloudWire.check_count!(count, key)
        Array(T).new(count) { |index| T.new(list.read_nvlist(index.to_s)) }
      end
    end

    # :nodoc:
    def self.check_count!(count : Int, key : String) : Nil
      raise ArgumentError.new("#{key}: more than #{MAX_ITEMS} entries") if count > MAX_ITEMS
    end
  end
end
