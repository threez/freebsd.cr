# Bindings for libzfs (`-lzfs`), libnvpair (`-lnvpair`) and libzutil
# (`-lzutil`), all part of the FreeBSD base system (OpenZFS userland).
#
# libzfs is what zfs(8) and zpool(8) are built on: it validates names and
# property values, converts human-readable values ("10G", "lz4") to their
# kernel form, issues the /dev/zfs ioctls and keeps a per-handle error
# (`libzfs_errno` / `libzfs_error_description`).
#
# The library has no stable ABI across OpenZFS releases, so these bindings
# avoid hard-coding anything that moves between versions: property enums
# are always resolved by name at runtime (`zfs_name_to_prop`,
# `zpool_name_to_prop`) and only long-stable constants and structs are
# mirrored here (checked against the FreeBSD 15.1 headers).
#
# libnvpair is the Solaris nvlist used by libzfs. Its symbols (`nvlist_*`)
# do not collide with FreeBSD's libnv, whose symbols are `FreeBSD_nvlist_*`.

{% if flag?(:freebsd) %}
  @[Link("nvpair")]
  lib LibNvpair
    alias Nvlist = Void*
    alias Nvpair = Void*

    NV_UNIQUE_NAME = 0x1_u32

    # data_type_t (subset)
    DATA_TYPE_BOOLEAN       =  1
    DATA_TYPE_UINT64        =  8
    DATA_TYPE_STRING        =  9
    DATA_TYPE_NVLIST        = 19
    DATA_TYPE_NVLIST_ARRAY  = 20
    DATA_TYPE_UINT64_ARRAY  = 16
    DATA_TYPE_BOOLEAN_VALUE = 21

    fun nvlist_alloc(nvl : Nvlist*, flag : UInt32, kmflag : Int32) : Int32
    fun nvlist_free(nvl : Nvlist) : Void
    fun nvlist_add_string(nvl : Nvlist, name : LibC::Char*, value : LibC::Char*) : Int32
    fun nvlist_add_uint64(nvl : Nvlist, name : LibC::Char*, value : UInt64) : Int32
    fun nvlist_add_nvlist(nvl : Nvlist, name : LibC::Char*, value : Nvlist) : Int32
    fun nvlist_add_nvlist_array(nvl : Nvlist, name : LibC::Char*, value : Nvlist*, count : UInt32) : Int32
    fun nvlist_lookup_string(nvl : Nvlist, name : LibC::Char*, value : LibC::Char**) : Int32
    fun nvlist_lookup_uint64(nvl : Nvlist, name : LibC::Char*, value : UInt64*) : Int32
    fun nvlist_lookup_nvlist(nvl : Nvlist, name : LibC::Char*, value : Nvlist*) : Int32
    fun nvlist_lookup_nvlist_array(nvl : Nvlist, name : LibC::Char*, value : Nvlist**, count : UInt32*) : Int32
    fun nvlist_lookup_uint64_array(nvl : Nvlist, name : LibC::Char*, value : UInt64**, count : UInt32*) : Int32
    fun nvlist_next_nvpair(nvl : Nvlist, pair : Nvpair) : Nvpair
    fun nvpair_name(pair : Nvpair) : LibC::Char*
    fun nvpair_type(pair : Nvpair) : Int32
    fun nvpair_value_string(pair : Nvpair, value : LibC::Char**) : Int32
    fun nvpair_value_uint64(pair : Nvpair, value : UInt64*) : Int32
    fun nvpair_value_nvlist(pair : Nvpair, value : Nvlist*) : Int32

    # Generic reading of any nvpair (channel program results, pool events).
    DATA_TYPE_BYTE          =  2
    DATA_TYPE_INT16         =  3
    DATA_TYPE_UINT16        =  4
    DATA_TYPE_INT32         =  5
    DATA_TYPE_UINT32        =  6
    DATA_TYPE_INT64         =  7
    DATA_TYPE_BYTE_ARRAY    = 10
    DATA_TYPE_INT16_ARRAY   = 11
    DATA_TYPE_UINT16_ARRAY  = 12
    DATA_TYPE_INT32_ARRAY   = 13
    DATA_TYPE_UINT32_ARRAY  = 14
    DATA_TYPE_INT64_ARRAY   = 15
    DATA_TYPE_STRING_ARRAY  = 17
    DATA_TYPE_HRTIME        = 18
    DATA_TYPE_INT8          = 22
    DATA_TYPE_UINT8         = 23
    DATA_TYPE_BOOLEAN_ARRAY = 24
    DATA_TYPE_INT8_ARRAY    = 25
    DATA_TYPE_UINT8_ARRAY   = 26
    DATA_TYPE_DOUBLE        = 27

    fun nvpair_value_boolean_value(pair : Nvpair, value : Int32*) : Int32
    fun nvpair_value_byte(pair : Nvpair, value : UInt8*) : Int32
    fun nvpair_value_int8(pair : Nvpair, value : Int8*) : Int32
    fun nvpair_value_uint8(pair : Nvpair, value : UInt8*) : Int32
    fun nvpair_value_int16(pair : Nvpair, value : Int16*) : Int32
    fun nvpair_value_uint16(pair : Nvpair, value : UInt16*) : Int32
    fun nvpair_value_int32(pair : Nvpair, value : Int32*) : Int32
    fun nvpair_value_uint32(pair : Nvpair, value : UInt32*) : Int32
    fun nvpair_value_int64(pair : Nvpair, value : Int64*) : Int32
    fun nvpair_value_hrtime(pair : Nvpair, value : Int64*) : Int32
    fun nvpair_value_double(pair : Nvpair, value : Float64*) : Int32
    fun nvpair_value_boolean_array(pair : Nvpair, value : Int32**, count : UInt32*) : Int32
    fun nvpair_value_byte_array(pair : Nvpair, value : UInt8**, count : UInt32*) : Int32
    fun nvpair_value_int8_array(pair : Nvpair, value : Int8**, count : UInt32*) : Int32
    fun nvpair_value_uint8_array(pair : Nvpair, value : UInt8**, count : UInt32*) : Int32
    fun nvpair_value_int16_array(pair : Nvpair, value : Int16**, count : UInt32*) : Int32
    fun nvpair_value_uint16_array(pair : Nvpair, value : UInt16**, count : UInt32*) : Int32
    fun nvpair_value_int32_array(pair : Nvpair, value : Int32**, count : UInt32*) : Int32
    fun nvpair_value_uint32_array(pair : Nvpair, value : UInt32**, count : UInt32*) : Int32
    fun nvpair_value_int64_array(pair : Nvpair, value : Int64**, count : UInt32*) : Int32
    fun nvpair_value_uint64_array(pair : Nvpair, value : UInt64**, count : UInt32*) : Int32
    fun nvpair_value_string_array(pair : Nvpair, value : LibC::Char***, count : UInt32*) : Int32
    fun nvpair_value_nvlist_array(pair : Nvpair, value : Nvlist**, count : UInt32*) : Int32

    fun nvlist_add_boolean(nvl : Nvlist, name : LibC::Char*) : Int32
    fun nvlist_add_boolean_value(nvl : Nvlist, name : LibC::Char*, value : Int32) : Int32
    fun nvlist_add_int64(nvl : Nvlist, name : LibC::Char*, value : Int64) : Int32
    fun nvlist_add_string_array(nvl : Nvlist, name : LibC::Char*, value : LibC::Char**, count : UInt32) : Int32
  end

  @[Link("zfs")]
  lib LibZFS
    alias LibzfsHandle = Void*
    alias ZfsHandle = Void*
    alias ZpoolHandle = Void*

    # zfs_type_t (bit flags, stable)
    ZFS_TYPE_FILESYSTEM = 1 << 0
    ZFS_TYPE_SNAPSHOT   = 1 << 1
    ZFS_TYPE_VOLUME     = 1 << 2
    ZFS_TYPE_POOL       = 1 << 3
    ZFS_TYPE_BOOKMARK   = 1 << 4
    ZFS_TYPE_DATASET    = ZFS_TYPE_FILESYSTEM | ZFS_TYPE_VOLUME | ZFS_TYPE_SNAPSHOT

    # zprop_source_t
    ZPROP_SRC_NONE      = 0x01
    ZPROP_SRC_DEFAULT   = 0x02
    ZPROP_SRC_TEMPORARY = 0x04
    ZPROP_SRC_LOCAL     = 0x08
    ZPROP_SRC_INHERITED = 0x10
    ZPROP_SRC_RECEIVED  = 0x20

    ZPROP_CONT  = -2
    ZPROP_INVAL = -1

    # zprop_type_t
    PROP_TYPE_NUMBER = 0
    PROP_TYPE_STRING = 1
    PROP_TYPE_INDEX  = 2

    # zpool_vdev_name flags
    VDEV_NAME_TYPE_ID = 1 << 3

    ZFS_MAXPROPLEN           = 8192
    ZFS_MAX_DATASET_NAME_LEN =  256

    # zfs_error_t: EZFS_NOMEM = 2000, then sequential.
    EZFS_NOMEM          = 2000
    EZFS_BADPROP        = 2001
    EZFS_PROPREADONLY   = 2002
    EZFS_PROPTYPE       = 2003
    EZFS_PROPNONINHERIT = 2004
    EZFS_PROPSPACE      = 2005
    EZFS_BADTYPE        = 2006
    EZFS_BUSY           = 2007
    EZFS_EXISTS         = 2008
    EZFS_NOENT          = 2009
    EZFS_BADSTREAM      = 2010
    EZFS_DSREADONLY     = 2011
    EZFS_VOLTOOBIG      = 2012
    EZFS_INVALIDNAME    = 2013
    EZFS_BADRESTORE     = 2014
    EZFS_BADBACKUP      = 2015
    EZFS_BADTARGET      = 2016
    EZFS_NODEVICE       = 2017
    EZFS_BADDEV         = 2018
    EZFS_NOREPLICAS     = 2019
    EZFS_RESILVERING    = 2020
    EZFS_BADVERSION     = 2021
    EZFS_POOLUNAVAIL    = 2022
    EZFS_DEVOVERFLOW    = 2023
    EZFS_BADPATH        = 2024
    EZFS_CROSSTARGET    = 2025
    EZFS_ZONED          = 2026
    EZFS_MOUNTFAILED    = 2027
    EZFS_UMOUNTFAILED   = 2028
    EZFS_PERM           = 2031
    EZFS_NOSPC          = 2032
    EZFS_INVALCONFIG    = 2037
    EZFS_NAMETOOLONG    = 2043
    EZFS_NOTSUP         = 2056
    EZFS_REFTAG_RELE    = 2059
    EZFS_REFTAG_HOLD    = 2060
    EZFS_TAGTOOLONG     = 2061
    EZFS_ACTIVE_POOL    = 2074

    # pool_scan_func_t / pool_scrub_cmd_t
    POOL_SCAN_NONE     = 0
    POOL_SCAN_SCRUB    = 1
    POOL_SCAN_RESILVER = 2
    POOL_SCRUB_NORMAL  = 0
    POOL_SCRUB_PAUSE   = 1

    # FreeBSD MNT_FORCE, used as MS_FORCE by libzfs.
    MS_FORCE = 0x00080000

    alias ZfsIterF = ZfsHandle, Void* -> Int32
    alias ZpoolIterF = ZpoolHandle, Void* -> Int32
    alias ZpropFunc = Int32, Void* -> Int32

    # renameflags_t is a struct of `unsigned int` bit-fields (recursive:1,
    # nounmount:1, forceunmount:1) passed by value; on amd64/arm64 that is
    # a single 32-bit integer with bit 0 = recursive.
    RENAME_RECURSIVE    = 0x1_u32
    RENAME_NOUNMOUNT    = 0x2_u32
    RENAME_FORCEUNMOUNT = 0x4_u32

    struct Sendflags
      verbosity : Int32
      replicate : Int32
      skipmissing : Int32
      doall : Int32
      fromorigin : Int32
      pad : Int32
      props : Int32
      dryrun : Int32
      parsable : Int32
      progress : Int32
      progressastitle : Int32
      largeblock : Int32
      embed_data : Int32
      compress : Int32
      raw : Int32
      backup : Int32
      holds : Int32
      saved : Int32
    end

    struct Recvflags
      verbose : Int32
      isprefix : Int32
      istail : Int32
      dryrun : Int32
      force : Int32
      canmountoff : Int32
      resumable : Int32
      byteswap : Int32
      nomount : Int32
      holds : Int32
      skipholds : Int32
      domount : Int32
      forceunmount : Int32
      heal : Int32
    end

    struct PoolConfigOps
      pco_refresh_config : Void*
      pco_pool_active : Void*
    end

    $libzfs_config_ops : PoolConfigOps

    # libzfs_core reads vfs.zfs.version.ioctl and errx(3)s when it does not
    # know the value, so it is checked up front (`Library.ioctl_version_known?`).
    ZFS_IOCVER_OZFS = 15

    # library
    fun libzfs_init : LibzfsHandle
    fun libzfs_fini(hdl : LibzfsHandle) : Void
    fun libzfs_print_on_error(hdl : LibzfsHandle, value : Int32) : Void
    fun libzfs_errno(hdl : LibzfsHandle) : Int32
    fun libzfs_error_action(hdl : LibzfsHandle) : LibC::Char*
    fun libzfs_error_description(hdl : LibzfsHandle) : LibC::Char*

    # property catalogue (no handle needed after *_prop_init)
    fun zfs_prop_init : Void
    fun zpool_prop_init : Void
    fun zpool_feature_init : Void
    fun zfs_name_to_prop(name : LibC::Char*) : Int32
    fun zpool_name_to_prop(name : LibC::Char*) : Int32
    fun zfs_prop_to_name(prop : Int32) : LibC::Char*
    fun zpool_prop_to_name(prop : Int32) : LibC::Char*
    fun zfs_prop_user(name : LibC::Char*) : Int32
    fun zfs_prop_get_type(prop : Int32) : Int32
    fun zpool_prop_get_type(prop : Int32) : Int32
    fun zfs_prop_readonly(prop : Int32) : Int32
    fun zpool_prop_readonly(prop : Int32) : Int32
    fun zfs_prop_setonce(prop : Int32) : Int32
    fun zfs_prop_inheritable(prop : Int32) : Int32
    fun zfs_prop_valid_for_type(prop : Int32, type : Int32, headcheck : Int32) : Int32
    fun zfs_prop_values(prop : Int32) : LibC::Char*
    fun zfs_prop_default_string(prop : Int32) : LibC::Char*
    fun zprop_iter(func : ZpropFunc, cb : Void*, show_all : Int32, ordered : Int32, type : Int32) : Int32
    fun zfs_name_valid(name : LibC::Char*, type : Int32) : Int32
    fun zfs_nicestrtonum(hdl : LibzfsHandle, value : LibC::Char*, num : UInt64*) : Int32

    # datasets
    fun zfs_open(hdl : LibzfsHandle, name : LibC::Char*, types : Int32) : ZfsHandle
    fun zfs_close(zhp : ZfsHandle) : Void
    fun zfs_get_type(zhp : ZfsHandle) : Int32
    fun zfs_get_name(zhp : ZfsHandle) : LibC::Char*
    fun zfs_get_pool_name(zhp : ZfsHandle) : LibC::Char*
    fun zfs_dataset_exists(hdl : LibzfsHandle, name : LibC::Char*, types : Int32) : Int32
    fun zfs_prop_get(zhp : ZfsHandle, prop : Int32, buf : LibC::Char*, len : LibC::SizeT,
                     src : Int32*, statbuf : LibC::Char*, statlen : LibC::SizeT, literal : Int32) : Int32
    fun zfs_prop_get_numeric(zhp : ZfsHandle, prop : Int32, value : UInt64*, src : Int32*,
                             statbuf : LibC::Char*, statlen : LibC::SizeT) : Int32
    fun zfs_prop_set(zhp : ZfsHandle, name : LibC::Char*, value : LibC::Char*) : Int32
    fun zfs_prop_set_list(zhp : ZfsHandle, props : LibNvpair::Nvlist) : Int32
    fun zfs_prop_inherit(zhp : ZfsHandle, name : LibC::Char*, received : Int32) : Int32
    fun zfs_get_user_props(zhp : ZfsHandle) : LibNvpair::Nvlist
    fun zfs_prop_userquota(name : LibC::Char*) : Int32
    fun zfs_prop_written(name : LibC::Char*) : Int32
    fun zfs_prop_get_userquota(zhp : ZfsHandle, name : LibC::Char*, buf : LibC::Char*, len : Int32, literal : Int32) : Int32
    fun zfs_prop_get_written(zhp : ZfsHandle, name : LibC::Char*, buf : LibC::Char*, len : Int32, literal : Int32) : Int32
    fun zfs_jail(zhp : ZfsHandle, jailid : Int32, attach : Int32) : Int32
    fun zfs_iter_filesystems_v2(zhp : ZfsHandle, flags : Int32, func : ZfsIterF, data : Void*) : Int32
    fun zfs_iter_snapshots_sorted_v2(zhp : ZfsHandle, flags : Int32, func : ZfsIterF, data : Void*,
                                     min_txg : UInt64, max_txg : UInt64) : Int32
    fun zfs_iter_root(hdl : LibzfsHandle, func : ZfsIterF, data : Void*) : Int32
    fun zfs_create(hdl : LibzfsHandle, path : LibC::Char*, type : Int32, props : LibNvpair::Nvlist) : Int32
    fun zfs_create_ancestors(hdl : LibzfsHandle, path : LibC::Char*) : Int32
    fun zfs_destroy(zhp : ZfsHandle, defer : Int32) : Int32
    fun zfs_clone(zhp : ZfsHandle, target : LibC::Char*, props : LibNvpair::Nvlist) : Int32
    fun zfs_snapshot(hdl : LibzfsHandle, path : LibC::Char*, recursive : Int32, props : LibNvpair::Nvlist) : Int32
    fun zfs_rollback(zhp : ZfsHandle, snap : ZfsHandle, force : Int32) : Int32
    fun zfs_rename(zhp : ZfsHandle, target : LibC::Char*, flags : UInt32) : Int32
    fun zfs_promote(zhp : ZfsHandle) : Int32
    fun zfs_hold(zhp : ZfsHandle, snapname : LibC::Char*, tag : LibC::Char*, recursive : Int32, cleanup_fd : Int32) : Int32
    fun zfs_release(zhp : ZfsHandle, snapname : LibC::Char*, tag : LibC::Char*, recursive : Int32) : Int32
    fun zfs_get_holds(zhp : ZfsHandle, nvl : LibNvpair::Nvlist*) : Int32
    fun zfs_is_mounted(zhp : ZfsHandle, where : LibC::Char**) : Int32
    fun zfs_mount(zhp : ZfsHandle, options : LibC::Char*, flags : Int32) : Int32
    fun zfs_unmount(zhp : ZfsHandle, mountpoint : LibC::Char*, flags : Int32) : Int32
    fun zfs_send_one(zhp : ZfsHandle, from : LibC::Char*, fd : Int32, flags : Sendflags*, redactbook : LibC::Char*) : Int32
    fun zfs_receive(hdl : LibzfsHandle, tosnap : LibC::Char*, props : LibNvpair::Nvlist,
                    flags : Recvflags*, infd : Int32, stream_avl : Void*) : Int32

    # feature flags (filled by zpool_feature_init, i.e. libzfs_init)
    struct ZfeatureInfo
      fi_feature : Int32
      fi_uname : LibC::Char*
      fi_guid : LibC::Char*
      fi_desc : LibC::Char*
      fi_flags : Int32
      fi_zfs_mod_supported : Int32
      fi_type : Int32
      fi_depends : Int32*
    end

    ZFEATURE_FLAG_NO_UPGRADE = 1 << 4

    # zpool_import_props flags (sys/fs/zfs.h)
    ZFS_IMPORT_NORMAL = 0

    $spa_feature_table : ZfeatureInfo[1]
    fun mincore = mincore(addr : Void*, length : LibC::SizeT, vec : UInt8*) : Int32
    fun zfeature_lookup_name(name : LibC::Char*, res : Int32*) : Int32
    fun zpool_load_compat(compat : LibC::Char*, features : Int32*, report : LibC::Char*, rlen : LibC::SizeT) : Int32

    # pools
    fun zpool_open_canfail(hdl : LibzfsHandle, name : LibC::Char*) : ZpoolHandle
    fun zpool_close(zhp : ZpoolHandle) : Void
    fun zpool_get_name(zhp : ZpoolHandle) : LibC::Char*
    fun zpool_get_state_str(zhp : ZpoolHandle) : LibC::Char*
    fun zpool_iter(hdl : LibzfsHandle, func : ZpoolIterF, data : Void*) : Int32
    fun zpool_get_prop(zhp : ZpoolHandle, prop : Int32, buf : LibC::Char*, len : LibC::SizeT,
                       src : Int32*, literal : Int32) : Int32
    fun zpool_set_prop(zhp : ZpoolHandle, name : LibC::Char*, value : LibC::Char*) : Int32
    fun zpool_get_config(zhp : ZpoolHandle, oldconfig : LibNvpair::Nvlist*) : LibNvpair::Nvlist
    fun zpool_refresh_stats(zhp : ZpoolHandle, missing : Int32*) : Int32
    fun zpool_state_to_name(state : Int32, aux : Int32) : LibC::Char*
    fun zpool_vdev_name(hdl : LibzfsHandle, zhp : ZpoolHandle, nv : LibNvpair::Nvlist, flags : Int32) : LibC::Char*
    fun zpool_create(hdl : LibzfsHandle, name : LibC::Char*, nvroot : LibNvpair::Nvlist,
                     props : LibNvpair::Nvlist, fsprops : LibNvpair::Nvlist) : Int32
    fun zpool_destroy(zhp : ZpoolHandle, log_str : LibC::Char*) : Int32
    fun zpool_export(zhp : ZpoolHandle, force : Int32, log_str : LibC::Char*) : Int32
    fun zpool_import(hdl : LibzfsHandle, config : LibNvpair::Nvlist, newname : LibC::Char*, altroot : LibC::Char*) : Int32
    fun zpool_import_props(hdl : LibzfsHandle, config : LibNvpair::Nvlist, newname : LibC::Char*,
                           props : LibNvpair::Nvlist, flags : Int32) : Int32
    fun zpool_in_use(hdl : LibzfsHandle, fd : Int32, state : Int32*, name : LibC::Char**, inuse : Int32*) : Int32
    fun zpool_enable_datasets(zhp : ZpoolHandle, mntopts : LibC::Char*, flags : Int32, nthreads : UInt32) : Int32
    fun zpool_disable_datasets(zhp : ZpoolHandle, force : Int32) : Int32
    fun zpool_scan(zhp : ZpoolHandle, func : Int32, cmd : Int32) : Int32
    fun zpool_prop_get_feature(zhp : ZpoolHandle, name : LibC::Char*, buf : LibC::Char*, len : LibC::SizeT) : Int32
    fun zpool_get_userprop(zhp : ZpoolHandle, name : LibC::Char*, buf : LibC::Char*, len : LibC::SizeT, src : Int32*) : Int32

    # pool event stream (zpool events)
    ZEVENT_NONBLOCK   = 0x1_u32
    ZEVENT_SEEK_END   = UInt64::MAX
    ZEVENT_SEEK_START = 0_u64
    fun zpool_events_next(hdl : LibzfsHandle, nvp : LibNvpair::Nvlist*, dropped : Int32*, flags : UInt32, zevent_fd : Int32) : Int32
    fun zpool_events_clear(hdl : LibzfsHandle, count : Int32*) : Int32
    fun zpool_events_seek(hdl : LibzfsHandle, eid : UInt64, zevent_fd : Int32) : Int32
  end

  # libzfs_core (`-lzfs_core`): the thin ioctl layer under libzfs. It is
  # initialized by `libzfs_init`, so calls go through `ZFS.with_handle`.
  @[Link("zfs_core")]
  lib LibZfsCore
    fun lzc_bookmark(bookmarks : LibNvpair::Nvlist, errlist : LibNvpair::Nvlist*) : Int32
    fun lzc_get_bookmarks(fsname : LibC::Char*, props : LibNvpair::Nvlist, bmarks : LibNvpair::Nvlist*) : Int32
    fun lzc_destroy_bookmarks(bmarks : LibNvpair::Nvlist, errlist : LibNvpair::Nvlist*) : Int32
    fun lzc_channel_program(pool : LibC::Char*, program : LibC::Char*, instrlimit : UInt64, memlimit : UInt64,
                            argnvl : LibNvpair::Nvlist, outnvl : LibNvpair::Nvlist*) : Int32
    fun lzc_channel_program_nosync(pool : LibC::Char*, program : LibC::Char*, instrlimit : UInt64, memlimit : UInt64,
                                   argnvl : LibNvpair::Nvlist, outnvl : LibNvpair::Nvlist*) : Int32
  end

  @[Link("zutil")]
  lib LibZutil
    struct ImportArgs
      path : LibC::Char**
      paths : Int32
      poolname : LibC::Char*
      guid : UInt64
      cachefile : LibC::Char*
      can_be_active : Int32
      scan : Int32
      policy : LibNvpair::Nvlist
      do_destroyed : Int32
      do_all : Int32
    end

    struct LibpcHandle
      lpc_error : Int32
      lpc_printerr : Int32
      lpc_open_access_error : Int32
      lpc_desc_active : Int32
      lpc_desc : LibC::Char[1024]
      lpc_ops : LibZFS::PoolConfigOps*
      lpc_lib_handle : Void*
    end

    fun zpool_search_import(lpch : LibpcHandle*, args : ImportArgs*) : LibNvpair::Nvlist
    fun libpc_error_description(lpch : LibpcHandle*) : LibC::Char*
    fun zfs_nicenum(num : UInt64, buf : LibC::Char*, buflen : LibC::SizeT) : Void
  end
{% end %}
