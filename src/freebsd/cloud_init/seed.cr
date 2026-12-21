module FreeBSD::CloudInit
  # A NoCloud seed: an ISO 9660 image with the volume id `cidata` and the
  # files `meta-data`, `user-data` and optionally `network-config` and
  # `vendor-data` in lower case (Rock Ridge keeps the names, which is why
  # the image is written with it). FreeBSD's rc script `nuageinit` finds it
  # as /dev/iso9660/cidata, mounts it and runs /usr/libexec/nuageinit.
  #
  # Built in memory over `FreeBSD::Archive::Writer`: no temporary
  # directory and no makefs(8) (libarchive buffers the image in its own
  # temporary file while writing).
  #
  # Attach the image to the VM as a CD-ROM (bhyve `ahci-cd`/`virtio-blk`
  # read-only disk, or `cd0`) before the first boot of an image that has
  # `/firstboot` (and `nuageinit_enable="YES"`, as in the BASIC-CLOUDINIT
  # images).
  class Seed
    VOLUME_ID = "cidata"

    property meta_data : MetaData | String
    property user_data : (UserData | String)?
    property network_config : (NetworkConfig | String)?
    property vendor_data : String?
    property volume_id : String

    def initialize(@meta_data : MetaData | String, @user_data : (UserData | String)? = nil,
                   @network_config : (NetworkConfig | String)? = nil, *,
                   @vendor_data : String? = nil, @volume_id : String = VOLUME_ID)
    end

    # The files of the seed by name, as written to the image. A raw
    # `String` user-data is taken as is (a script starting with `#!` or a
    # cloud-config document starting with `#cloud-config`).
    def files : Hash(String, String)
      files = {} of String => String
      files["meta-data"] = text(meta_data)
      user_data.try do |data|
        content = text(data)
        unless content.starts_with?("#cloud-config") || content.starts_with?("#!") || content.starts_with?("Content-Type: multipart/")
          Log.warn { "user-data does not start with #cloud-config, #! or a MIME header: nuageinit will not run it" }
        end
        files["user-data"] = content
      end
      network_config.try do |config|
        content = text(config)
        NetworkConfig.unsupported_sections(content).each { |warning| Log.warn { warning } } if config.is_a?(String)
        files["network-config"] = content
      end
      vendor_data.try { |content| files["vendor-data"] = content }
      files
    end

    # Writes the ISO image to *io* (not closed).
    def write(io : IO, *, mtime : Time = Time.utc) : Nil
      Archive::Writer.iso9660(io, volume_id: volume_id, rock_ridge: true) do |iso|
        files.each do |name, content|
          iso.add_file(name, content, mode: 0o644, mtime: mtime)
        end
      end
    end

    # The image as bytes.
    def to_slice(*, mtime : Time = Time.utc) : Bytes
      io = IO::Memory.new
      write(io, mtime: mtime)
      io.to_slice
    end

    # Writes the image to *path*: a new file next to it (random name,
    # `O_EXCL | O_NOFOLLOW`), mode *mode*, synced and renamed over *path*.
    # The seed holds password hashes, SSH keys and commands, so the default
    # mode is 0600 (readable only by the owner; pass `0o644` or `0o640` when
    # a hypervisor running as another user must read it). A symlink or
    # another non-regular file at *path* raises `FreeBSD::SafeFS::Error`
    # instead of being written through or replaced.
    def write_file(path : String, *, mtime : Time = Time.utc, mode : Int32 = 0o600) : Nil
      SafeFS.write_file(nil, path, to_slice(mtime: mtime), mode: mode)
    end

    private def text(value : MetaData | UserData | NetworkConfig | String) : String
      value.is_a?(String) ? value : value.to_yaml
    end
  end
end
