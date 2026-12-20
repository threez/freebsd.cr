module FreeBSD::CloudInit
  # One entry of a network config v2 `ethernets:` map. nuageinit
  # understands exactly these keys: `match` (`macaddress`, `name`,
  # `driver`), `set-name`, `wakeonlan`, `mtu`, `dhcp4`, `addresses`,
  # `nameservers` (`search`, `addresses`), `gateway4` and `gateway6`.
  # Addresses are CIDR strings (`"192.0.2.10/24"`, `"2001:db8::10/64"`).
  class Ethernet
    property match_macaddress : String?
    property match_name : String?
    property match_driver : String?
    property set_name : String?
    property wakeonlan : Bool?
    property mtu : Int32?
    property dhcp4 : Bool?
    property addresses = [] of String
    property gateway4 : String?
    property gateway6 : String?
    property nameserver_addresses = [] of String
    property nameserver_search = [] of String
    # Other keys (`dhcp6`, `routes`, `optional`, ...): written, but
    # reported as ignored by nuageinit.
    property extra = {} of String => YAML::Any

    def initialize(*, @dhcp4 : Bool? = nil, @addresses : Array(String) = [] of String,
                   @gateway4 : String? = nil, @gateway6 : String? = nil, @mtu : Int32? = nil,
                   @match_macaddress : String? = nil, @match_name : String? = nil,
                   @match_driver : String? = nil, @set_name : String? = nil)
    end

    SUPPORTED_KEYS = %w[match set-name wakeonlan mtu dhcp4 addresses nameservers gateway4 gateway6]

    # :nodoc:
    def to_cloud_any : YAML::Any
      map = YamlSupport.map
      if match_macaddress || match_name || match_driver
        match = YamlSupport.map
        YamlSupport.put(match, "macaddress", match_macaddress)
        YamlSupport.put(match, "name", match_name)
        YamlSupport.put(match, "driver", match_driver)
        YamlSupport.put(map, "match", YAML::Any.new(match))
      end
      YamlSupport.put(map, "set-name", set_name)
      YamlSupport.put(map, "wakeonlan", wakeonlan)
      YamlSupport.put(map, "mtu", mtu)
      YamlSupport.put(map, "dhcp4", dhcp4)
      YamlSupport.put(map, "addresses", addresses)
      if !nameserver_addresses.empty? || !nameserver_search.empty?
        nameservers = YamlSupport.map
        YamlSupport.put(nameservers, "search", nameserver_search)
        YamlSupport.put(nameservers, "addresses", nameserver_addresses)
        YamlSupport.put(map, "nameservers", YAML::Any.new(nameservers))
      end
      YamlSupport.put(map, "gateway4", gateway4)
      YamlSupport.put(map, "gateway6", gateway6)
      extra.each { |key, value| YamlSupport.put(map, key, value) }
      YAML::Any.new(map)
    end

    # What nuageinit will not do with this entry.
    def warnings(name : String) : Array(String)
      list = [] of String
      extra.each_key do |key|
        list << "ethernets.#{name}.#{key} is ignored by nuageinit"
      end
      if set_name && !match_macaddress
        list << "ethernets.#{name}.set-name only takes effect together with match.macaddress"
      end
      if !addresses.empty? && dhcp4
        list << "ethernets.#{name}: dhcp4 wins, addresses are ignored by nuageinit"
      end
      if (gateway4 || gateway6 || !nameserver_addresses.empty?) && addresses.empty?
        list << "ethernets.#{name}: gateways and nameservers are only applied together with static addresses"
      end
      list
    end
  end

  # Network config v2 (netplan style), the only version nuageinit reads
  # (`ethernets` only; bonds, bridges, vlans and wifis are ignored).
  # Goes into the seed as `network-config`, or under `network:` in user-data.
  class NetworkConfig
    getter ethernets = {} of String => Ethernet

    def initialize
    end

    # Adds (or replaces) the ethernet *name*; yields it for setup.
    def ethernet(name : String, ethernet : Ethernet = Ethernet.new) : Ethernet
      ethernets[name] = ethernet
    end

    def ethernet(name : String, **options) : Ethernet
      ethernets[name] = Ethernet.new(**options)
    end

    # The `version: 2` document (the content of the `network-config` file).
    def to_yaml : String
      YamlSupport.document(to_cloud_any.as_h)
    end

    # :nodoc:
    def to_cloud_any : YAML::Any
      map = YamlSupport.map
      YamlSupport.put(map, "version", 2)
      YamlSupport.put(map, "ethernets", ethernets.transform_values(&.to_cloud_any))
      YAML::Any.new(map)
    end

    def warnings : Array(String)
      list = [] of String
      ethernets.each { |name, ethernet| list.concat(ethernet.warnings(name)) }
      list
    end

    # Top-level sections of a network-config document that nuageinit
    # skips (everything except `version` and `ethernets`; a `version: 1`
    # document is skipped as a whole).
    def self.unsupported_sections(yaml : String) : Array(String)
      parsed = YAML.parse(yaml)
      hash = parsed.as_h? || return [] of String
      list = [] of String
      if hash[YAML::Any.new("version")]?.try(&.as_i?) == 1
        list << "network config version 1 is not read by nuageinit (it needs version 2 `ethernets`)"
      end
      hash.each_key do |key|
        name = key.as_s? || next
        next if name.in?("version", "ethernets", "config")
        list << "network section #{name.inspect} is ignored by nuageinit"
      end
      list
    end
  end
end
