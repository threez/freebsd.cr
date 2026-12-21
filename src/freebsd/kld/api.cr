module FreeBSD::Kld
  # A file in the kernel linker: the kernel itself (id 1) or a loaded
  # `.ko`, as a row of kldstat(8).
  record LinkerFile, id : Int32, name : String, path : String, refs : Int32, address : UInt64, size : UInt64 do
    # The kernel itself, holding the modules built into it.
    def kernel? : Bool
      id == 1
    end

    # The modules this file contains (`kldstat -v`).
    def modules : Array(KernelModule)
      Kld.modules_of(id)
    end

    # Unloads this file; see `Kld.unload`.
    def unload(*, force : Bool = false) : Nil
      Kld.unload(id, force: force)
    end

    # The kldstat(8) row: id, refs, address, size (hex) and name.
    def to_s(io : IO) : Nil
      io << id.to_s.rjust(2) << ' ' << refs.to_s.rjust(4) << " 0x" << address.to_s(16)
      io << ' ' << size.to_s(16).rjust(8) << ' ' << name
    end
  end

  # A module registered in the kernel (`kldstat -m`): a driver, file
  # system, syscall or other `DECLARE_MODULE` unit. `data` is the
  # module-specific value (e.g. a syscall module's number). `file_id` is
  # the `LinkerFile` that holds it, when known.
  record KernelModule, id : Int32, name : String, refs : Int32, data : UInt64, file_id : Int32? do
    # The file holding this module.
    def file : LinkerFile?
      file_id.try { |file| Kld.file?(file) }
    end
  end

  # A kernel symbol found by `Kld.symbol`.
  record KernelSymbol, name : String, address : UInt64, size : UInt64

  # The files in the kernel linker, in load order (kldstat(8)).
  def self.files : Array(LinkerFile)
    files = [] of LinkerFile
    each_file { |file| files << file }
    files
  end

  # Calls the block with every file in the kernel linker.
  def self.each_file(& : LinkerFile ->) : Nil
    {% if flag?(:freebsd) %}
      id = 0
      loop do
        id = LibKld.kldnext(id)
        break if id == 0
        raise Error.from_errno("kldnext", id.to_s) if id < 0
        # A file unloaded meanwhile is skipped.
        file = stat?(id)
        yield file if file
      end
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The file with this id; raises `NotFoundError`.
  def self.file(id : Int32) : LinkerFile
    file?(id) || raise NotFoundError.new("kldstat", "kldstat #{id}: no such file")
  end

  # The file with this id, or nil.
  def self.file?(id : Int32) : LinkerFile?
    {% if flag?(:freebsd) %}
      stat?(id)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The loaded file by name (`"if_bridge"`, `"if_bridge.ko"` or a path's
  # basename), like `kldstat -n`; raises `NotFoundError`.
  def self.find(name : String) : LinkerFile
    find?(name) || raise NotFoundError.new("kldfind", "kldfind #{name}: not loaded")
  end

  # The loaded file by name, or nil.
  def self.find?(name : String) : LinkerFile?
    {% if flag?(:freebsd) %}
      check_name!("kldfind", name)
      id = LibKld.kldfind(name)
      if id < 0
        return nil if Errno.value.enoent?
        raise Error.from_errno("kldfind", name)
      end
      stat?(id)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # True when `name` is available in the kernel: a loaded file of that
  # name, or a module of that name, which covers drivers built into the
  # kernel (`if_bridge` in a custom kernel, `if_lo` in GENERIC).
  def self.loaded?(name : String) : Bool
    return true if find?(name)
    base = ::File.basename(name).rchop(".ko")
    !module_id?(base).nil?
  end

  # A module name: letters, digits, `_`, `.`, `+`, `-`, not starting with
  # `-` or `.`; no `/`, so it cannot name a file outside `kern.module_path`.
  MODULE_NAME = /\A[A-Za-z0-9_][A-Za-z0-9_.+-]*\z/

  # Raises `InvalidError` for a name with a NUL byte (the C call would use
  # only the text before it, so a check made on the full string and the name
  # the kernel sees would differ).
  private def self.check_name!(op : String, name : String) : String
    raise InvalidError.new(op, "#{op}: name contains a NUL byte", Errno::EINVAL) if name.includes?('\0')
    name
  end

  # Loads a kernel module file by name (searched in `kern.module_path`),
  # with its dependencies, like kldload(8). Raises
  # `AlreadyLoadedError` when it (or a module in it) is loaded already,
  # `NotFoundError` when there is no such file, `PermissionError` without
  # root, in a jail or at a raised securelevel.
  #
  # *name* must be a plain module name (`MODULE_NAME`): a name with `/`
  # would make kldload(2) load an arbitrary file into the kernel, so it
  # raises `InvalidError` unless *path* is true, which says the caller means
  # a file path (give only paths you control, never external input).
  def self.load(name : String, *, path : Bool = false) : LinkerFile
    {% if flag?(:freebsd) %}
      check_name!("kldload", name)
      if name.empty? || name.starts_with?('-') || (!path && !name.matches?(MODULE_NAME))
        raise InvalidError.new("kldload", "kldload #{name.inspect}: not a module name (pass path: true to load a file by path)", Errno::EINVAL)
      end
      id = LibKld.kldload(name)
      raise Error.from_errno("kldload", name) if id < 0
      file(id)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Loads `name` unless it is available already (`loaded?`), like
  # `kldload -n`. Returns true when it was loaded now.
  # *path* is as for `load`.
  def self.ensure_loaded(name : String, *, path : Bool = false) : Bool
    return false if loaded?(name)
    load(name, path: path)
    true
  rescue AlreadyLoadedError
    false
  end

  # Unloads a file by name or id, like kldunload(8). `force: true`
  # unloads even when a module asks to stay (`kldunload -f`). Raises
  # `BusyError` when the file is in use (other files depend on it, or the
  # kernel loaded it as a dependency) and `NotFoundError` when it is not
  # loaded.
  def self.unload(target : String | Int32, *, force : Bool = false) : Nil
    {% if flag?(:freebsd) %}
      id = target.is_a?(String) ? find(target).id : target
      flags = force ? LibKld::LINKER_UNLOAD_FORCE : LibKld::LINKER_UNLOAD_NORMAL
      raise Error.from_errno("kldunload", target.to_s) if LibKld.kldunloadf(id, flags) != 0
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # Every module in the kernel, grouped by file (`kldstat -v`).
  def self.modules : Array(KernelModule)
    files.flat_map(&.modules)
  end

  # The module of that name (`kldstat -m`), or nil.
  def self.module?(name : String) : KernelModule?
    {% if flag?(:freebsd) %}
      id = module_id?(name) || return nil
      each_file do |file|
        found = modules_of(file.id).find { |mod| mod.id == id }
        return found if found
      end
      module_stat?(id, nil)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # The module of that name; raises `NotFoundError`.
  def self.module(name : String) : KernelModule
    module?(name) || raise NotFoundError.new("modfind", "modfind #{name}: no such module")
  end

  # Looks a symbol up in the kernel and its loaded files, or in one file
  # (by name or id), like kldsym(2). Raises `NotFoundError` for an
  # unknown symbol.
  def self.symbol(name : String, file : String | Int32? = nil) : KernelSymbol
    symbol?(name, file) || raise NotFoundError.new("kldsym", "kldsym #{name}: no such symbol")
  end

  # The symbol, or nil when unknown.
  def self.symbol?(name : String, file : String | Int32? = nil) : KernelSymbol?
    {% if flag?(:freebsd) %}
      check_name!("kldsym", name)
      id = case file
           in String then find(file).id
           in Int32  then file
           in Nil    then 0
           end
      lookup = LibKld::KldSymLookup.new
      lookup.version = sizeof(LibKld::KldSymLookup)
      lookup.symname = name.to_unsafe
      if LibKld.kldsym(id, LibKld::KLDSYM_LOOKUP, pointerof(lookup).as(Void*)) != 0
        return nil if Errno.value.enoent?
        raise Error.from_errno("kldsym", name)
      end
      KernelSymbol.new(name, lookup.symvalue.to_u64, lookup.symsize.to_u64)
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  # :nodoc:
  def self.modules_of(file_id : Int32) : Array(KernelModule)
    {% if flag?(:freebsd) %}
      modules = [] of KernelModule
      id = LibKld.kldfirstmod(file_id)
      while id > 0
        module_stat?(id, file_id).try { |mod| modules << mod }
        id = LibKld.modfnext(id)
      end
      modules
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end

  {% if flag?(:freebsd) %}
    private def self.stat?(id : Int32) : LinkerFile?
      stat = LibKld::KldFileStat.new
      stat.version = sizeof(LibKld::KldFileStat)
      if LibKld.kldstat(id, pointerof(stat)) != 0
        return nil if Errno.value.enoent?
        raise Error.from_errno("kldstat", id.to_s)
      end
      LinkerFile.new(id: stat.id, name: c_string(stat.name.to_slice), path: c_string(stat.pathname.to_slice),
        refs: stat.refs, address: stat.address.address.to_u64, size: stat.size.to_u64)
    end

    private def self.module_stat?(id : Int32, file_id : Int32?) : KernelModule?
      stat = LibKld::ModuleStat.new
      stat.version = sizeof(LibKld::ModuleStat)
      if LibKld.modstat(id, pointerof(stat)) != 0
        return nil if Errno.value.enoent?
        raise Error.from_errno("modstat", id.to_s)
      end
      KernelModule.new(id: stat.id, name: c_string(stat.name.to_slice), refs: stat.refs,
        data: stat.data.to_u64, file_id: file_id)
    end

    private def self.module_id?(name : String) : Int32?
      check_name!("modfind", name)
      id = LibKld.modfind(name)
      return id if id >= 0
      return nil if Errno.value.enoent?
      raise Error.from_errno("modfind", name)
    end

    private def self.c_string(bytes : Bytes) : String
      String.new(bytes[0, bytes.index(0_u8) || bytes.size])
    end
  {% else %}
    private def self.module_id?(name : String) : Int32?
      raise UnsupportedPlatformError.new
    end
  {% end %}
end
