module FreeBSD::ZFS
  class Pool
    # A pool feature flag known to libzfs (`zpool-features(7)`).
    record Feature, name : String, guid : String, description : String, supported : Bool, upgradable : Bool do
      # Supported by the running kernel module.
      def supported? : Bool
        supported
      end
    end

    # Every feature flag libzfs knows, in libzfs's order (see
    # `zpool upgrade -v`). `Pool.create` enables the supported ones unless
    # told otherwise.
    def self.features : Array(Feature)
      {% if flag?(:freebsd) %}
        ZFS.with_catalogue { feature_table.map { |info| feature_from(info) } }
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    {% if flag?(:freebsd) %}
      # spa_feature_table is `zfeature_info_t[SPA_FEATURES]`; SPA_FEATURES
      # grows with every OpenZFS release, so the entries are walked while
      # they are self-consistent (index matches and the name resolves back
      # to the same index).
      private def self.feature_table : Array(LibZFS::ZfeatureInfo)
        table = pointerof(LibZFS.spa_feature_table).as(LibZFS::ZfeatureInfo*)
        entries = [] of LibZFS::ZfeatureInfo
        256.times do |index|
          break unless readable?(table + index) # never read past the end of the mapping
          info = table[index]
          break unless info.fi_feature == index && !info.fi_uname.null?
          found = -1
          break unless LibZFS.zfeature_lookup_name(info.fi_uname, pointerof(found)) == 0 && found == index
          entries << info
        end
        entries
      end

      # True when the whole of *entry* is in mapped memory (`mincore(2)` fails
      # with ENOMEM for unmapped pages). The table has no length symbol, so
      # the walk reads one entry past the end of a complete table; this keeps
      # that read inside the library's data segment.
      private def self.readable?(entry : LibZFS::ZfeatureInfo*) : Bool
        page = LibC.sysconf(LibC::SC_PAGESIZE).to_u64
        first = entry.address & ~(page - 1)
        last = (entry.address + sizeof(LibZFS::ZfeatureInfo) - 1) & ~(page - 1)
        vec = uninitialized UInt8[2]
        length = last - first + page
        LibZFS.mincore(Pointer(Void).new(first), length, vec.to_unsafe) == 0
      end

      private def self.feature_from(info : LibZFS::ZfeatureInfo) : Feature
        Feature.new(String.new(info.fi_uname),
          info.fi_guid.null? ? "" : String.new(info.fi_guid),
          info.fi_desc.null? ? "" : String.new(info.fi_desc),
          info.fi_zfs_mod_supported != 0,
          info.fi_flags & LibZFS::ZFEATURE_FLAG_NO_UPGRADE == 0)
      end

      # Adds `feature@<name>=enabled` for every supported feature in the
      # `compatibility` set (all of them by default), like zpool(8) does
      # unless `-d` or `-o version=` is given. Explicit `feature@x=disabled`
      # entries are dropped (disabled is the kernel's default).
      protected def self.with_default_features(props : Array({String, String})) : Array({String, String})
        return props if props.any? { |key, _| key == "version" }
        compat = props.find { |key, _| key == "compatibility" }.try &.[1]
        requested = Array(Int32).new(1024, 0)
        report = Bytes.new(1024)
        status = ZFS.with_catalogue do
          LibZFS.zpool_load_compat(ZFS.cstr(compat), requested.to_unsafe, report.to_unsafe, report.size)
        end
        unless status <= 1 # OK, WARNTOKEN
          raise InvalidError.new("zpool_load_compat", "compatibility #{compat.inspect}: #{String.new(report.to_unsafe)}")
        end
        result = props.reject { |key, value| key.starts_with?("feature@") && value == "disabled" }
        explicit = props.compact_map { |key, _| key.lchop?("feature@") }
        ZFS.with_catalogue do
          feature_table.each_with_index do |info, index|
            name = String.new(info.fi_uname)
            next if explicit.includes?(name)
            next unless info.fi_zfs_mod_supported != 0 && requested[index] != 0
            result << {"feature@#{name}", "enabled"}
          end
        end
        result
      end
    {% end %}
  end
end
