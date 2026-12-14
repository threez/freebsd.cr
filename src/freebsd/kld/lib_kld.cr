{% if flag?(:freebsd) %}
  # kldload(2) and friends (<sys/linker.h>, <sys/module.h>).
  lib LibKld
    MAXPATHLEN           = 1024
    MAXMODNAME           = 1024
    LINKER_UNLOAD_NORMAL =    0
    LINKER_UNLOAD_FORCE  =    1
    KLDSYM_LOOKUP        =    1

    struct KldFileStat
      version : LibC::Int
      name : LibC::Char[MAXPATHLEN]
      refs : LibC::Int
      id : LibC::Int
      address : Void*
      size : LibC::SizeT
      pathname : LibC::Char[MAXPATHLEN]
    end

    struct ModuleStat
      version : LibC::Int
      name : LibC::Char[MAXMODNAME]
      refs : LibC::Int
      id : LibC::Int
      data : LibC::ULong # modspecific_t: int / u_int / long / u_long
    end

    struct KldSymLookup
      version : LibC::Int
      symname : LibC::Char*
      symvalue : LibC::ULong
      symsize : LibC::SizeT
    end

    fun kldload(file : LibC::Char*) : LibC::Int
    fun kldunloadf(fileid : LibC::Int, flags : LibC::Int) : LibC::Int
    fun kldfind(file : LibC::Char*) : LibC::Int
    fun kldnext(fileid : LibC::Int) : LibC::Int
    fun kldstat(fileid : LibC::Int, stat : KldFileStat*) : LibC::Int
    fun kldfirstmod(fileid : LibC::Int) : LibC::Int
    fun kldsym(fileid : LibC::Int, cmd : LibC::Int, data : Void*) : LibC::Int
    fun modnext(modid : LibC::Int) : LibC::Int
    fun modfnext(modid : LibC::Int) : LibC::Int
    fun modstat(modid : LibC::Int, stat : ModuleStat*) : LibC::Int
    fun modfind(name : LibC::Char*) : LibC::Int
  end
{% end %}
