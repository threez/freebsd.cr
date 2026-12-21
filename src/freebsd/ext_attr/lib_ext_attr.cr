{% if flag?(:freebsd) %}
  # extattr(2) (<sys/extattr.h>).
  lib LibExtAttr
    NAMESPACE_USER   = 1
    NAMESPACE_SYSTEM = 2

    fun extattr_get_file(path : LibC::Char*, ns : LibC::Int, name : LibC::Char*, data : Void*, nbytes : LibC::SizeT) : LibC::SSizeT
    fun extattr_get_link(path : LibC::Char*, ns : LibC::Int, name : LibC::Char*, data : Void*, nbytes : LibC::SizeT) : LibC::SSizeT
    fun extattr_get_fd(fd : LibC::Int, ns : LibC::Int, name : LibC::Char*, data : Void*, nbytes : LibC::SizeT) : LibC::SSizeT
    fun extattr_set_file(path : LibC::Char*, ns : LibC::Int, name : LibC::Char*, data : Void*, nbytes : LibC::SizeT) : LibC::SSizeT
    fun extattr_set_link(path : LibC::Char*, ns : LibC::Int, name : LibC::Char*, data : Void*, nbytes : LibC::SizeT) : LibC::SSizeT
    fun extattr_set_fd(fd : LibC::Int, ns : LibC::Int, name : LibC::Char*, data : Void*, nbytes : LibC::SizeT) : LibC::SSizeT
    fun extattr_delete_file(path : LibC::Char*, ns : LibC::Int, name : LibC::Char*) : LibC::Int
    fun extattr_delete_link(path : LibC::Char*, ns : LibC::Int, name : LibC::Char*) : LibC::Int
    fun extattr_delete_fd(fd : LibC::Int, ns : LibC::Int, name : LibC::Char*) : LibC::Int
    fun extattr_list_file(path : LibC::Char*, ns : LibC::Int, data : Void*, nbytes : LibC::SizeT) : LibC::SSizeT
    fun extattr_list_link(path : LibC::Char*, ns : LibC::Int, data : Void*, nbytes : LibC::SizeT) : LibC::SSizeT
    fun extattr_list_fd(fd : LibC::Int, ns : LibC::Int, data : Void*, nbytes : LibC::SizeT) : LibC::SSizeT
  end
{% end %}
