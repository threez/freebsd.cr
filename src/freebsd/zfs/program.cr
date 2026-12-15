module FreeBSD::ZFS
  # A channel program failed: a Lua error, the instruction or memory limit,
  # or a return value too large. `message` is the Lua error when there is
  # one (`zfs program` prints the same text).
  class ProgramError < Error
    # The errno the kernel returned (`ETIMEDOUT` for the instruction limit,
    # `ENOSPC` for the memory limit, `ECHRNG` for a Lua runtime error).
    getter errno : Errno
    # Instructions executed before the limit was hit (`ETIMEDOUT`), if known.
    getter instructions : UInt64?

    def initialize(message : String, @errno : Errno, @instructions : UInt64? = nil)
      super("lzc_channel_program", message)
    end
  end

  # Instruction limit of `ZFS.program` when none is given (10 million).
  PROGRAM_INSTRUCTION_LIMIT = 10_000_000_u64
  # Memory limit of `ZFS.program` when none is given (10 MiB).
  PROGRAM_MEMORY_LIMIT = 10_u64 * 1024 * 1024

  # Runs a ZFS channel program (`zfs program`): a Lua script the kernel
  # executes atomically in one transaction group of *pool*. *args* arrive
  # in the script as `...` with an `argv` table, like `zfs program`'s
  # arguments. Returns what the script returns (tables become hashes), or
  # nil when it returns nothing.
  #
  # With `sync: false` the program runs read-only, outside a txg sync
  # (`zfs program -n`); it may not change anything. Raises `ProgramError`
  # on a Lua error or exceeded limit.
  #
  # ```
  # FreeBSD::ZFS.program("tank", <<-LUA, ["tank/www"])
  #   args = ...
  #   snaps = {}
  #   for snap in zfs.list.snapshots(args["argv"][1]) do
  #     snaps[#snaps + 1] = snap
  #   end
  #   return snaps
  #   LUA
  #
  #
  # # => {"1" => "tank/www@a", "2" => "tank/www@b"}
  # ```
  def self.program(pool : String, source : String, args : Enumerable(String) = [] of String, *,
                   sync : Bool = true,
                   instruction_limit : Int = PROGRAM_INSTRUCTION_LIMIT,
                   memory_limit : Int = PROGRAM_MEMORY_LIMIT) : NvValue
    {% if flag?(:freebsd) %}
      argnvl = NvList.new
      outnvl = LibNvpair::Nvlist.null
      begin
        argnvl["argv"] = args.to_a
        ret = with_handle do
          if sync
            LibZfsCore.lzc_channel_program(pool, source, instruction_limit.to_u64, memory_limit.to_u64, argnvl.ptr, pointerof(outnvl))
          else
            LibZfsCore.lzc_channel_program_nosync(pool, source, instruction_limit.to_u64, memory_limit.to_u64, argnvl.ptr, pointerof(outnvl))
          end
        end
        result = outnvl.null? ? {} of String => NvValue : NvList.new(outnvl, false).to_h
        raise program_error(Errno.new(ret), result, pool) unless ret == 0
        result["return"]?
      ensure
        argnvl.free
        LibNvpair.nvlist_free(outnvl) unless outnvl.null?
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  private def self.program_error(errno : Errno, result : Hash(String, NvValue), pool : String) : Error
    if lua = result["error"]?.as?(String)
      ProgramError.new(lua, errno, result["instrlimit"]?.as?(UInt64))
    else
      case errno
      when Errno::EINVAL    then ProgramError.new("Invalid instruction or memory limit.", errno)
      when Errno::ENOMEM    then ProgramError.new("Return value too large.", errno)
      when Errno::ENOSPC    then ProgramError.new("Memory limit exhausted.", errno)
      when Errno::ETIMEDOUT then ProgramError.new("Timed out.", errno)
      else                       Error.from_errno("lzc_channel_program", errno, pool)
      end
    end
  end
end
