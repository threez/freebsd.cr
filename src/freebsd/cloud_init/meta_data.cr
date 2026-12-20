module FreeBSD::CloudInit
  # The NoCloud `meta-data` file. nuageinit reads the hostname
  # (`local-hostname`, then `hostname`), `public_keys` (added as authorized
  # keys of the default user and root) and `uuid` (for `phone_home`);
  # `instance-id` is required by the NoCloud format but not used by
  # nuageinit. Note that a new `instance-id` alone does not start a second
  # first boot: nuageinit only runs when `/firstboot` exists (see
  # `CloudInit.rearm`).
  class MetaData
    property instance_id : String
    property local_hostname : String?
    property hostname : String?
    property public_keys : Array(String) = [] of String
    property uuid : String?
    property extra = {} of String => YAML::Any

    def initialize(@instance_id : String, *, @local_hostname : String? = nil, @hostname : String? = nil,
                   @public_keys : Array(String) = [] of String, @uuid : String? = nil)
    end

    SUPPORTED_KEYS = %w[local-hostname hostname public_keys uuid]

    def warnings : Array(String)
      list = [] of String
      if instance_id.empty?
        list << "instance-id is empty"
      end
      extra.each_key do |key|
        next if SUPPORTED_KEYS.includes?(key) || key == "instance-id"
        list << "meta-data key #{key.inspect} is ignored by nuageinit"
      end
      list
    end

    # The YAML document. Logs `#warnings` on `freebsd.cloud_init`.
    def to_yaml : String
      warnings.each { |warning| Log.warn { warning } }
      map = YamlSupport.map
      YamlSupport.put(map, "instance-id", instance_id)
      YamlSupport.put(map, "local-hostname", local_hostname)
      YamlSupport.put(map, "hostname", hostname)
      YamlSupport.put(map, "public_keys", public_keys)
      YamlSupport.put(map, "uuid", uuid)
      extra.each { |key, value| YamlSupport.put(map, key, value) }
      YamlSupport.document(map)
    end
  end
end
