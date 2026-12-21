require "./api"
require "./iso"
require "../../capsicum"

lib LibSvcSeed
  fun shm_open(path : UInt8*, flags : Int32, mode : UInt16) : Int32
end

module FreeBSD::Services::CloudInit
  # What the service does with a root descriptor for `rearm`: look up, list
  # and stat (`lookup`, `read`, `fstat`), unlink and rmdir the old keys and
  # caches (`unlinkat`), and write `/firstboot` through a temporary file
  # (`create`, `write`, `seek` which a write open asks for, `fchmod`, `fsync`,
  # rename source and target). Found by removing each right in turn: every
  # one listed makes a rearm fail without it. Not given: `mkdirat`,
  # `symlinkat`, `linkat`, `fexecve`, `mmap`, `ftruncate`, `futimes`,
  # `fchflags`, `fchown` (the new file is owned by the service's user, as
  # `rearm` does as root) and `fcntl`: it cannot make a directory or a link,
  # run a program, or change owners, flags or times.
  REARM_RIGHTS = [
    (1_u64 << 57) | 0x0000000000000001_u64,                            # read
    (1_u64 << 57) | 0x0000000000000002_u64,                            # write
    (1_u64 << 57) | 0x000000000000000c_u64,                            # seek
    (1_u64 << 57) | 0x0000000000000040_u64,                            # create
    (1_u64 << 57) | 0x0000000000000100_u64,                            # fsync
    (1_u64 << 57) | 0x0000000000000400_u64,                            # lookup
    (1_u64 << 57) | 0x0000000000002000_u64,                            # fchmod
    (1_u64 << 57) | 0x0000000000080000_u64,                            # fstat
    (1_u64 << 57) | (0x0000000000000400_u64 | 0x0000000010000000_u64), # unlinkat
    (1_u64 << 57) | (0x0000000000000400_u64 | 0x0000000004000000_u64), # renameat source
    (1_u64 << 57) | (0x0000000000000400_u64 | 0x0000040000000000_u64), # renameat target
  ]

  # The rights of the directory descriptor a client sends to `rearm` (what a
  # `directory` directive of the client process needs, with `exact_rights: true`).
  def self.rearm_rights : Array(::FreeBSD::Capsicum::Capability::Right)
    REARM_RIGHTS.map { |bits| ::FreeBSD::Capsicum::Capability::Right.new(bits) }
  end

  # The handler of `Api`. Everything is off until switched on:
  #
  # - *allow_seed*: `build_seed`.
  # - *allow_rearm*: `rearm`; *allow_hostid*: also its `hostid` option (the
  #   guest then gets a new hostid(7)).
  # - *allow_plaintext_passwords* / *allow_private_keys*: the opt-ins of
  #   `FreeBSD::CloudInit::UserData`. Without them a seed with a clear-text
  #   password or a private host key is refused (`PlaintextPassword`,
  #   `PrivateKey`), however the client asks.
  # - *allow_extra*: the free-form `extra` YAML keys of the documents.
  # - *max_image*: the largest image in bytes.
  class Server < Api::Handler
    DEFAULT_MAX_IMAGE = 4_u64 * 1024 * 1024

    def initialize(*, @allow_seed : Bool = false, @allow_rearm : Bool = false, @allow_hostid : Bool = false,
                   @allow_plaintext_passwords : Bool = false, @allow_private_keys : Bool = false,
                   @allow_extra : Bool = false, @max_image : UInt64 = DEFAULT_MAX_IMAGE)
    end

    def build_seed(meta : Records::Meta, user_data : Records::UserData, network : Records::Network?) : IO::FileDescriptor
      deny!("build_seed") unless @allow_seed
      deny!("extra") if !@allow_extra && extra?(meta, user_data, network)
      files = begin
        model = user_data.to_model(allow_plaintext_passwords: @allow_plaintext_passwords, allow_private_keys: @allow_private_keys)
        ::FreeBSD::CloudInit::Seed.new(meta.to_model, model, network.try(&.to_model)).files
      rescue ex : ::FreeBSD::CloudInit::PlaintextPasswordError
        raise Api::PlaintextPassword.new(reason: ex.message || "plain-text password")
      rescue ex : ::FreeBSD::CloudInit::PrivateKeyError
        raise Api::PrivateKey.new(reason: ex.message || "private key")
      rescue ex : ::FreeBSD::CloudInit::ValidationError | ::FreeBSD::CloudInit::Error | ::FreeBSD::Crypt::Error | ArgumentError
        raise Api::Invalid.new(reason: ex.message || ex.class.name)
      end
      image = Iso.build(files)
      begin
        raise Api::TooLarge.new(limit: @max_image) if image.size.to_u64 > @max_image
        anonymous_file(image)
      ensure
        ::FreeBSD::CloudInit::Seed.wipe(image)
      end
    end

    def rearm(root : IO::FileDescriptor, host_keys : Bool, authorized_keys : Bool, clean_cache : Bool, hostid : Bool) : Records::Rearmed
      deny!("rearm") unless @allow_rearm
      deny!("hostid") if hostid && !@allow_hostid
      stat = uninitialized LibC::Stat
      raise Api::Failed.new(reason: "root: fstat failed") if LibC.fstat(root.fd, pointerof(stat)) != 0
      raise Api::Invalid.new(reason: "root is not a directory") unless ::FreeBSD::SafeFS.directory?(stat)
      # Our copy of the descriptor loses every right a rearm does not need.
      ::FreeBSD::Capsicum::Capability::Rights.new.add_raw(REARM_RIGHTS).apply_to(root)
      result = ::FreeBSD::CloudInit.rearm_at(root.fd, host_keys: host_keys, authorized_keys: authorized_keys,
        clean_cache: clean_cache, hostid: hostid)
      Records::Rearmed.from(result)
    rescue ex : ::FreeBSD::SafeFS::Error
      raise Api::Failed.new(reason: ex.message || "file system error")
    end

    private def deny!(what : String) : NoReturn
      raise Api::Denied.new(what: what)
    end

    private def extra?(meta : Records::Meta, data : Records::UserData, network : Records::Network?) : Bool
      return true unless meta.extra.empty? && data.extra.empty?
      return true if data.network.try { |inner| inner.ethernets.any? { |ethernet| !ethernet.extra.empty? } }
      network.try { |inner| inner.ethernets.any? { |ethernet| !ethernet.extra.empty? } } || false
    end

    # An anonymous shared memory file (`shm_open(SHM_ANON)`, no name in any
    # namespace; allowed in capability mode) holding *image*, positioned at 0.
    private def anonymous_file(image : Bytes) : IO::FileDescriptor
      {% if flag?(:freebsd) %}
        fd = LibSvcSeed.shm_open(Pointer(UInt8).new(1_u64), 0x0002 | 0x00100000, 0o600_u16) # O_RDWR | O_CLOEXEC
        raise IO::Error.from_errno("shm_open") if fd < 0
        begin
          raise IO::Error.from_errno("ftruncate") if LibC.ftruncate(fd, image.size) != 0
          written = 0
          while written < image.size
            count = LibC.write(fd, image.to_unsafe + written, image.size - written)
            if count < 0
              next if Errno.value.eintr?
              raise IO::Error.from_errno("write")
            end
            written += count
          end
          raise IO::Error.from_errno("lseek") if LibC.lseek(fd, 0, 0) < 0
        rescue ex
          LibC.close(fd)
          raise ex
        end
        IO::FileDescriptor.new(fd)
      {% else %}
        raise ::FreeBSD::Capsicum::UnsupportedPlatformError.new
      {% end %}
    end
  end
end
