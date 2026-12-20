{% if flag?(:freebsd) %}
  # libutil pw_util(3), gr_util and login_cap(3); libc getloginclass(2)
  # and setloginclass(2). `struct passwd` and `struct group` stay opaque:
  # records are built as text and parsed by pw_scan / gr_scan, so no
  # struct layout is mirrored.
  @[Link("util")]
  lib LibUsers
    PWSCAN_MASTER = 0x01

    alias Passwd = Void
    alias Group = Void

    struct LoginCap
      lc_class : LibC::Char*
      lc_cap : LibC::Char*
      lc_style : LibC::Char*
    end

    fun pw_init(dir : LibC::Char*, master : LibC::Char*) : LibC::Int
    fun pw_fini : Void
    fun pw_tmp(mfd : LibC::Int) : LibC::Int
    fun pw_copy(ffd : LibC::Int, tfd : LibC::Int, pw : Passwd*, old : Passwd*) : LibC::Int
    fun pw_scan(line : LibC::Char*, flags : LibC::Int) : Passwd*
    fun pw_mkdb(user : LibC::Char*) : LibC::Int

    fun gr_init(dir : LibC::Char*, master : LibC::Char*) : LibC::Int
    fun gr_fini : Void
    fun gr_tmp(mfd : LibC::Int) : LibC::Int
    fun gr_copy(ffd : LibC::Int, tfd : LibC::Int, gr : Group*, old : Group*) : LibC::Int
    fun gr_scan(line : LibC::Char*) : Group*
    fun gr_mkdb : LibC::Int

    fun login_close(lc : LoginCap*) : Void
    fun login_getclassbyname(name : LibC::Char*, pwd : Passwd*) : LoginCap*
    fun login_getcapstr(lc : LoginCap*, cap : LibC::Char*, def : LibC::Char*, error : LibC::Char*) : LibC::Char*
    fun login_getcaptime(lc : LoginCap*, cap : LibC::Char*, def : Int64, error : Int64) : Int64
    fun login_getcapnum(lc : LoginCap*, cap : LibC::Char*, def : Int64, error : Int64) : Int64
    fun login_getcapsize(lc : LoginCap*, cap : LibC::Char*, def : Int64, error : Int64) : Int64
    fun login_getcapbool(lc : LoginCap*, cap : LibC::Char*, def : LibC::Int) : LibC::Int
    fun setusercontext(lc : LoginCap*, pwd : Passwd*, uid : LibC::UInt, flags : LibC::UInt) : LibC::Int

    fun getloginclass(buf : LibC::Char*, size : LibC::SizeT) : LibC::Int
    fun setloginclass(name : LibC::Char*) : LibC::Int
  end
{% end %}
