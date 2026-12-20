{% if flag?(:freebsd) %}
  # kenv(2) (<kenv.h>, <sys/kenv.h>).
  lib LibKenv
    KENV_GET         = 0
    KENV_SET         = 1
    KENV_UNSET       = 2
    KENV_DUMP        = 3
    KENV_DUMP_LOADER = 4
    KENV_DUMP_STATIC = 5

    KENV_MNAMELEN = 128
    KENV_MVALLEN  = 128

    fun kenv(action : LibC::Int, name : LibC::Char*, value : LibC::Char*, len : LibC::Int) : LibC::Int
  end
{% end %}
