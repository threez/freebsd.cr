{% if flag?(:freebsd) %}
  # crypt(3) of libcrypt (<unistd.h>). `crypt_r` takes a caller buffer, so
  # it is safe to call from several threads.
  @[Link("crypt")]
  lib LibCrypt
    # struct crypt_data: int initialized; char __buf[256];
    struct CryptData
      initialized : LibC::Int
      buf : UInt8[256]
    end

    fun explicit_bzero(buf : Void*, len : LibC::SizeT) : Void
    fun crypt_r(key : LibC::Char*, salt : LibC::Char*, data : CryptData*) : LibC::Char*
  end
{% end %}
