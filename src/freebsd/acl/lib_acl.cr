{% if flag?(:freebsd) %}
  # acl(3) (<sys/acl.h>). An `acl_t` is a pointer to libc's `struct
  # acl_t_struct`, whose layout <sys/acl.h> publishes (`_ACL_PRIVATE`); the
  # structs below mirror it so entries convert without the per-entry calls.
  lib LibACL
    ACL_MAX_ENTRIES = 254

    struct AclEntry
      tag : UInt32
      id : UInt32
      perm : UInt32
      entry_type : UInt16
      flags : UInt16
    end

    struct Acl
      maxcnt : UInt32
      cnt : UInt32
      spare : Int32[4]
      entries : AclEntry[ACL_MAX_ENTRIES]
    end

    struct AclT
      acl : Acl
      cur_entry : Int32
      brand : Int32
    end

    ACL_TEXT_VERBOSE     = 0x01
    ACL_TEXT_NUMERIC_IDS = 0x02
    ACL_TEXT_APPEND_ID   = 0x04
    PC_ACL_EXTENDED      =   59
    PC_ACL_NFS4          =   64

    fun acl_init(count : LibC::Int) : AclT*
    fun acl_free(obj : Void*) : LibC::Int
    fun acl_dup(acl : AclT*) : AclT*
    fun acl_get_file(path : LibC::Char*, type : UInt32) : AclT*
    fun acl_get_link_np(path : LibC::Char*, type : UInt32) : AclT*
    fun acl_get_fd_np(fd : LibC::Int, type : UInt32) : AclT*
    fun acl_set_file(path : LibC::Char*, type : UInt32, acl : AclT*) : LibC::Int
    fun acl_set_link_np(path : LibC::Char*, type : UInt32, acl : AclT*) : LibC::Int
    fun acl_set_fd_np(fd : LibC::Int, acl : AclT*, type : UInt32) : LibC::Int
    fun acl_delete_file_np(path : LibC::Char*, type : UInt32) : LibC::Int
    fun acl_delete_link_np(path : LibC::Char*, type : UInt32) : LibC::Int
    fun acl_delete_fd_np(fd : LibC::Int, type : UInt32) : LibC::Int
    fun acl_valid(acl : AclT*) : LibC::Int
    fun acl_valid_file_np(path : LibC::Char*, type : UInt32, acl : AclT*) : LibC::Int
    fun acl_valid_link_np(path : LibC::Char*, type : UInt32, acl : AclT*) : LibC::Int
    fun acl_valid_fd_np(fd : LibC::Int, type : UInt32, acl : AclT*) : LibC::Int
    fun acl_to_text_np(acl : AclT*, len : LibC::SSizeT*, flags : LibC::Int) : LibC::Char*
    fun acl_from_text(text : LibC::Char*) : AclT*
    fun acl_get_brand_np(acl : AclT*, brand : LibC::Int*) : LibC::Int
    fun acl_is_trivial_np(acl : AclT*, trivial : LibC::Int*) : LibC::Int
    fun acl_equiv_mode_np(acl : AclT*, mode : LibC::UInt*) : LibC::Int
    fun acl_from_mode_np(mode : LibC::UShort) : AclT*
    fun acl_strip_np(acl : AclT*, recalculate_mask : LibC::Int) : AclT*
    fun acl_calc_mask(acl : AclT**) : LibC::Int
    fun acl_extended_file_np(path : LibC::Char*) : LibC::Int
    fun acl_extended_file_nofollow_np(path : LibC::Char*) : LibC::Int
    fun acl_delete_def_file(path : LibC::Char*) : LibC::Int
    fun pathconf(path : LibC::Char*, name : LibC::Int) : LibC::Long
    fun fpathconf(fd : LibC::Int, name : LibC::Int) : LibC::Long
  end
{% end %}
