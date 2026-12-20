{% if flag?(:freebsd) %}
  require "../zfs/lib_zfs"

  # libbe (`-lbe`, /usr/include/be.h), the library behind bectl(8). It
  # builds on libzfs; its property lists are libnvpair nvlists
  # (`LibNvpair`, shared with `FreeBSD::ZFS`).
  @[Link("be")]
  lib LibBe
    alias Handle = Void*

    MAXPATHLEN = 512

    # be_error_t
    ERR_SUCCESS     =  0
    ERR_INVALIDNAME =  1
    ERR_EXISTS      =  2
    ERR_NOENT       =  3
    ERR_PERMS       =  4
    ERR_DESTROYACT  =  5
    ERR_DESTROYMNT  =  6
    ERR_BADPATH     =  7
    ERR_PATHBUSY    =  8
    ERR_PATHLEN     =  9
    ERR_BADMOUNT    = 10
    ERR_NOORIGIN    = 11
    ERR_MOUNTED     = 12
    ERR_NOMOUNT     = 13
    ERR_ZFSOPEN     = 14
    ERR_ZFSCLONE    = 15
    ERR_IO          = 16
    ERR_NOPOOL      = 17
    ERR_NOMEM       = 18
    ERR_UNKNOWN     = 19
    ERR_INVORIGIN   = 20
    ERR_HASCLONES   = 21

    # be_destroy_opt_t
    DESTROY_FORCE      = 1
    DESTROY_ORIGIN     = 2
    DESTROY_AUTOORIGIN = 4

    # be_mount_opt_t
    MNT_FORCE = 1
    MNT_DEEP  = 2

    fun libbe_init(root : LibC::Char*) : Handle
    fun libbe_close(hdl : Handle) : Void
    fun libbe_errno(hdl : Handle) : Int32
    fun libbe_error_description(hdl : Handle) : LibC::Char*
    fun libbe_print_on_error(hdl : Handle, doprint : Bool) : Void

    fun be_active_name(hdl : Handle) : LibC::Char*
    fun be_active_path(hdl : Handle) : LibC::Char*
    fun be_nextboot_name(hdl : Handle) : LibC::Char*
    fun be_nextboot_path(hdl : Handle) : LibC::Char*
    fun be_root_path(hdl : Handle) : LibC::Char*

    fun be_get_bootenv_props(hdl : Handle, list : LibNvpair::Nvlist) : Int32
    fun be_get_dataset_props(hdl : Handle, dataset : LibC::Char*, props : LibNvpair::Nvlist) : Int32
    fun be_get_dataset_snapshots(hdl : Handle, dataset : LibC::Char*, list : LibNvpair::Nvlist) : Int32
    fun be_prop_list_alloc(list : LibNvpair::Nvlist*) : Int32
    fun be_prop_list_free(list : LibNvpair::Nvlist) : Void

    fun be_activate(hdl : Handle, name : LibC::Char*, temporary : Bool) : Int32
    fun be_deactivate(hdl : Handle, name : LibC::Char*, temporary : Bool) : Int32
    fun be_is_auto_snapshot_name(hdl : Handle, snap : LibC::Char*) : Bool

    fun be_create(hdl : Handle, name : LibC::Char*) : Int32
    fun be_create_depth(hdl : Handle, name : LibC::Char*, snap : LibC::Char*, depth : Int32) : Int32
    fun be_create_empty(hdl : Handle, name : LibC::Char*) : Int32
    fun be_create_from_existing(hdl : Handle, name : LibC::Char*, origin : LibC::Char*) : Int32
    fun be_create_from_existing_snap(hdl : Handle, name : LibC::Char*, snap : LibC::Char*) : Int32
    fun be_snapshot(hdl : Handle, name : LibC::Char*, snap : LibC::Char*, recursive : Bool, result : LibC::Char*) : Int32
    fun be_rename(hdl : Handle, old : LibC::Char*, new : LibC::Char*) : Int32
    fun be_destroy(hdl : Handle, name : LibC::Char*, options : Int32) : Int32

    fun be_mount(hdl : Handle, name : LibC::Char*, mountpoint : LibC::Char*, flags : Int32, result : LibC::Char*) : Int32
    fun be_unmount(hdl : Handle, name : LibC::Char*, flags : Int32) : Int32
    fun be_mounted_at(hdl : Handle, path : LibC::Char*, details : LibNvpair::Nvlist) : Int32

    fun be_root_concat(hdl : Handle, name : LibC::Char*, result : LibC::Char*) : Int32
    fun be_validate_name(hdl : Handle, name : LibC::Char*) : Int32
    fun be_validate_snap(hdl : Handle, snap : LibC::Char*) : Int32
    fun be_exists(hdl : Handle, name : LibC::Char*) : Int32

    fun be_export(hdl : Handle, name : LibC::Char*, fd : Int32) : Int32
    fun be_import(hdl : Handle, name : LibC::Char*, fd : Int32) : Int32
    fun be_log_history(hdl : Handle, message : LibC::Char*) : Int32
  end
{% end %}
