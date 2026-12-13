# The rctl(2) system calls. They live in libc, so nothing extra is linked.
# Every call takes a NUL-terminated rule or filter string (rctl(8) syntax with
# full subject names, numeric ids and no units) and, for the queries, writes a
# comma-separated answer into the output buffer (ERANGE when it is too small).

{% if flag?(:freebsd) %}
  lib LibRctl
    fun rctl_get_racct(inbufp : LibC::Char*, inbuflen : LibC::SizeT, outbufp : LibC::Char*, outbuflen : LibC::SizeT) : Int32
    fun rctl_get_rules(inbufp : LibC::Char*, inbuflen : LibC::SizeT, outbufp : LibC::Char*, outbuflen : LibC::SizeT) : Int32
    fun rctl_get_limits(inbufp : LibC::Char*, inbuflen : LibC::SizeT, outbufp : LibC::Char*, outbuflen : LibC::SizeT) : Int32
    fun rctl_add_rule(inbufp : LibC::Char*, inbuflen : LibC::SizeT, outbufp : LibC::Char*, outbuflen : LibC::SizeT) : Int32
    fun rctl_remove_rule(inbufp : LibC::Char*, inbuflen : LibC::SizeT, outbufp : LibC::Char*, outbuflen : LibC::SizeT) : Int32
  end
{% end %}
