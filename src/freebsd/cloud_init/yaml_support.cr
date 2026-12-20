module FreeBSD::CloudInit
  # :nodoc:
  # Helpers to build documents as `YAML::Any` trees: optional values that
  # are nil or empty are left out, so a serialised document only holds what
  # was set. The std YAML writer takes care of quoting (`"true"`, `"123"`).
  module YamlSupport
    alias Map = Hash(YAML::Any, YAML::Any)

    def self.map : Map
      Map.new
    end

    # Sets `key: value` unless the value is nil or an empty collection.
    def self.put(map : Map, key : String, value) : Nil
      return if value.nil?
      return if value.responds_to?(:empty?) && value.empty? && !value.is_a?(String)
      map[YAML::Any.new(key)] = any(value)
    end

    def self.any(value) : YAML::Any
      case value
      when YAML::Any
        value
      when Hash
        result = map
        value.each { |key, item| result[YAML::Any.new(key.to_s)] = any(item) }
        YAML::Any.new(result)
      when Array
        YAML::Any.new(value.map { |item| any(item) })
      when String, Bool, Int
        YAML::Any.new(value)
      else
        if value.responds_to?(:to_cloud_any)
          value.to_cloud_any
        else
          raise ArgumentError.new("cannot serialise #{value.class}")
        end
      end
    end

    # The document text without the leading `---` marker.
    def self.document(map : Map) : String
      YAML::Any.new(map).to_yaml.sub(/\A---\s*\n/, "")
    end
  end
end
