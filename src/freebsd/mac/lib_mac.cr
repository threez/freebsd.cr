# <security/mac_bsdextended/mac_bsdextended.h> and <ugidfw.h> (FreeBSD
# 15.1); checked against the headers by spec/mac/layout_spec.cr.
lib LibUgidfw
  MB_VERSION = 2

  struct Subject
    flags : Int32
    neg : Int32
    uid_min : UInt32
    uid_max : UInt32
    gid_min : UInt32
    gid_max : UInt32
    prison : Int32
  end

  struct Object
    flags : Int32
    neg : Int32
    uid_min : UInt32
    uid_max : UInt32
    gid_min : UInt32
    gid_max : UInt32
    fsid : Int32[2]
    type : Int32
  end

  struct Rule
    subject : Subject
    object : Object
    mode : UInt16
  end
end

{% if flag?(:freebsd) %}
  @[Link("ugidfw")]
  lib LibUgidfw
    fun bsde_rule_to_string(rule : Rule*, buf : LibC::Char*, buflen : LibC::SizeT) : Int32
    fun bsde_parse_rule_string(string : LibC::Char*, rule : Rule*, buflen : LibC::SizeT, errstr : LibC::Char*) : Int32
    fun bsde_get_rule_count(buflen : LibC::SizeT, errstr : LibC::Char*) : Int32
    fun bsde_get_rule_slots(buflen : LibC::SizeT, errstr : LibC::Char*) : Int32
    fun bsde_get_rule(rulenum : Int32, rule : Rule*, errlen : LibC::SizeT, errstr : LibC::Char*) : Int32
    fun bsde_delete_rule(rulenum : Int32, buflen : LibC::SizeT, errstr : LibC::Char*) : Int32
    fun bsde_set_rule(rulenum : Int32, rule : Rule*, buflen : LibC::SizeT, errstr : LibC::Char*) : Int32
    fun bsde_add_rule(rulenum : Int32*, rule : Rule*, buflen : LibC::SizeT, errstr : LibC::Char*) : Int32
  end
{% end %}

lib LibMAC
  fun kldload(file : LibC::Char*) : LibC::Int
end
