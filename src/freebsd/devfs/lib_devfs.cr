# The devfs rule ioctls (fs/devfs/devfs.h). They are sent to an open devfs
# mount point (normally /dev); rulesets are global to the kernel, while
# "use" and "apply" act on that mount.

{% if flag?(:freebsd) %}
  lib LibDevfs
    DEVFS_MAGIC      = 0xdb0a087a_u32
    DEVFS_MAXPTRNLEN =            200

    DRC_DSWFLAGS = 0x001
    DRC_PATHPTRN = 0x002

    DRA_BACTS  = 0x001
    DRA_UID    = 0x002
    DRA_GID    = 0x004
    DRA_MODE   = 0x008
    DRA_INCSET = 0x010

    DRB_HIDE   = 0x001
    DRB_UNHIDE = 0x002

    # struct devfs_rule (236 bytes)
    struct Rule
      dr_magic : UInt32
      dr_id : UInt32
      dr_icond : Int32
      dr_dswflags : Int32
      dr_pathptrn : LibC::Char[200]
      dr_iacts : Int32
      dr_bacts : Int32
      dr_uid : UInt32
      dr_gid : UInt32
      dr_mode : UInt16
      dr_incset : UInt16
    end

    DEVFSIO_RADD     = 0xc0ec4400_u64
    DEVFSIO_RDEL     = 0x80044401_u64
    DEVFSIO_RAPPLY   = 0x80ec4402_u64
    DEVFSIO_RAPPLYID = 0x80044403_u64
    DEVFSIO_RGETNEXT = 0xc0ec4404_u64
    DEVFSIO_SUSE     = 0x8002440a_u64
    DEVFSIO_SAPPLY   = 0x8002440b_u64
    DEVFSIO_SGETNEXT = 0xc002440c_u64

    fun ioctl(fd : Int32, request : LibC::ULong, ...) : Int32
  end
{% end %}
