# The mount system calls (libc): nmount(2) takes the filesystem type, mount
# point, source and every option as name/value iovec pairs; getfsstat(2) and
# statfs(2) describe mounted filesystems; unmount(2) removes them.

{% if flag?(:freebsd) %}
  lib LibMount
    MFSNAMELEN =   16
    MNAMELEN   = 1024

    MNT_WAIT   = 1
    MNT_NOWAIT = 2

    struct Fsid
      val : Int32[2]
    end

    # FreeBSD 12+ `struct statfs` (2344 bytes).
    struct Statfs
      f_version : UInt32
      f_type : UInt32
      f_flags : UInt64
      f_bsize : UInt64
      f_iosize : UInt64
      f_blocks : UInt64
      f_bfree : UInt64
      f_bavail : Int64
      f_files : UInt64
      f_ffree : Int64
      f_syncwrites : UInt64
      f_asyncwrites : UInt64
      f_syncreads : UInt64
      f_asyncreads : UInt64
      f_nvnodelistsize : UInt32
      f_spare0 : UInt32
      f_spare : UInt64[9]
      f_namemax : UInt32
      f_owner : UInt32
      f_fsid : Fsid
      f_charspare : LibC::Char[80]
      f_fstypename : LibC::Char[16]
      f_mntfromname : LibC::Char[1024]
      f_mntonname : LibC::Char[1024]
    end

    struct Iovec
      iov_base : Void*
      iov_len : LibC::SizeT
    end

    fun nmount(iov : Iovec*, niov : UInt32, flags : Int32) : Int32
    fun unmount(dir : LibC::Char*, flags : Int32) : Int32
    fun getfsstat(buf : Statfs*, bufsize : LibC::Long, mode : Int32) : Int32
    fun statfs(path : LibC::Char*, buf : Statfs*) : Int32
  end
{% end %}
