module FreeBSD::Pkg
  # Wraps a `struct pkg_event*` for the duration of an event callback.
  #
  # Do NOT retain an `Event` beyond the callback block — the pointer is only
  # valid for the callback's stack frame.
  #
  # ## Payload accessors
  #
  # `struct pkg_event` is a 4-byte `type` followed by a union at byte offset
  # 8. Every accessor reads the union member that belongs to the event's
  # `kind` and returns `nil` for any other kind, so calling the wrong one
  # (say `message` on a `ProgressTick`) is harmless. The member offsets are
  # the constants in `Offsets`, compared with `<pkg.h>` by
  # `spec/pkg/layout_spec.cr`.
  struct Event
    # All event kinds — a direct alias of `LibPkg::PkgEventT` (the C enum).
    # Values are authoritative in `lib_pkg.cr` and checked against the
    # installed `pkg.h` by the layout spec.
    alias Kind = LibPkg::PkgEventT

    # Byte offsets inside the payload union (which starts at offset 8 of
    # `struct pkg_event`), as in `<pkg.h>` on 64-bit platforms.
    module Offsets
      PAYLOAD = 8

      # e_errno { func, arg, no }
      ERRNO_FUNC =  0
      ERRNO_ARG  =  8
      ERRNO_NO   = 16
      # e_plugin_errno { plugin, func, arg, no }
      PLUGIN_ERRNO_FUNC =  8
      PLUGIN_ERRNO_ARG  = 16
      PLUGIN_ERRNO_NO   = 24
      # e_upd_add / e_upd_remove { total, done }
      UPDATE_TOTAL = 0
      UPDATE_DONE  = 4
      # e_debug { level, msg }
      DEBUG_LEVEL = 0
      DEBUG_MSG   = 8
      # e_plugin_info / e_plugin_error { plugin, msg }
      PLUGIN_MSG = 8
      # e_progress_tick { current, total }
      PROGRESS_CURRENT = 0
      PROGRESS_TOTAL   = 8
      # e_install_finished { pkg, old }, e_upgrade_begin / _finished { n, o }
      PACKAGE     = 0
      OLD_PACKAGE = 8
      NEW_PACKAGE = 0
      # e_incremental_update { reponame, processed } is not exposed.
      # e_integrity_finished { conflicting }
      CONFLICTING = 0
    end

    # Kinds whose payload starts with a `char *msg` (notice, error,
    # progress start, pkg message).
    MESSAGE_KINDS = {Kind::Notice, Kind::Error, Kind::ProgressStart, Kind::Message}
    # Kinds whose payload starts with a `struct pkg *`.
    PACKAGE_KINDS = {
      Kind::InstallBegin, Kind::InstallFinished, Kind::DeinstallBegin, Kind::DeinstallFinished,
      Kind::UpgradeBegin, Kind::UpgradeFinished, Kind::ExtractBegin, Kind::ExtractFinished,
      Kind::DeleteFilesBegin, Kind::DeleteFilesFinished, Kind::AddDepsBegin, Kind::AddDepsFinished,
      Kind::PkgFetchBegin, Kind::AlreadyInstalled, Kind::MissingDep, Kind::Locked, Kind::Required,
      Kind::FileMismatch, Kind::DirMissing, Kind::FileMissing, Kind::FileMetaMismatch,
      Kind::DirMetaMismatch, Kind::FileMetaOk, Kind::DirMetaOk,
    }

    def initialize(@raw : LibPkg::PkgEvent*)
    end

    # The event kind discriminant.
    def kind : Kind
      {% if flag?(:freebsd) %}
        @raw.value.type
      {% else %}
        Kind::InstallBegin
      {% end %}
    end

    # Human-readable message. Valid for: `Notice`, `Error`, `ProgressStart`,
    # `Message`, `Debug`, `PluginInfo`, `PluginError`; nil otherwise.
    def message : String?
      if kind.in?(MESSAGE_KINDS)
        string_at(0)
      elsif kind.debug?
        string_at(Offsets::DEBUG_MSG)
      elsif kind.plugin_info? || kind.plugin_error?
        string_at(Offsets::PLUGIN_MSG)
      end
    end

    # URL being fetched. Valid for: `Fetching`, `FetchBegin`, `FetchFinished`.
    def url : String?
      string_at(0) if kind.fetching? || kind.fetch_begin? || kind.fetch_finished?
    end

    # The package involved (for the upgrade events: the new one). Valid for
    # the kinds in `PACKAGE_KINDS` (`InstallBegin`/`InstallFinished`,
    # `DeinstallBegin`/`DeinstallFinished`, `ExtractBegin`/`ExtractFinished`,
    # `AlreadyInstalled`, `Locked`, `Required`, `MissingDep`, ...); nil otherwise.
    def package : Package?
      package_at(Offsets::PACKAGE) if kind.in?(PACKAGE_KINDS)
    end

    # The outgoing (old) package. Valid for: `UpgradeBegin`, `UpgradeFinished`
    # and `InstallFinished` (nil there when nothing was replaced).
    def old_package : Package?
      package_at(Offsets::OLD_PACKAGE) if kind.upgrade_begin? || kind.upgrade_finished? || kind.install_finished?
    end

    # The incoming (new) package. Valid for: `UpgradeBegin`, `UpgradeFinished`.
    def new_package : Package?
      package_at(Offsets::NEW_PACKAGE) if kind.upgrade_begin? || kind.upgrade_finished?
    end

    # Bytes downloaded so far. Valid for: `ProgressTick`.
    def progress_current : Int64?
      int64_at(Offsets::PROGRESS_CURRENT) if kind.progress_tick?
    end

    # Total bytes to download. Valid for: `ProgressTick`.
    def progress_total : Int64?
      int64_at(Offsets::PROGRESS_TOTAL) if kind.progress_tick?
    end

    # Number of packages processed so far. Valid for: `UpdateAdd`, `UpdateRemove`.
    def update_done : Int32?
      int32_at(Offsets::UPDATE_DONE) if kind.update_add? || kind.update_remove?
    end

    # Total number of packages to process. Valid for: `UpdateAdd`, `UpdateRemove`.
    def update_total : Int32?
      int32_at(Offsets::UPDATE_TOTAL) if kind.update_add? || kind.update_remove?
    end

    # Debug verbosity level. Valid for: `Debug`.
    def debug_level : Int32?
      int32_at(Offsets::DEBUG_LEVEL) if kind.debug?
    end

    # Repository name. Valid for: `NoRemoteDb`.
    def repo_name : String?
      string_at(0) if kind.no_remote_db?
    end

    # System error number. Valid for: `Errno`, `PluginErrno`.
    def error_no : Int32?
      if kind.errno?
        int32_at(Offsets::ERRNO_NO)
      elsif kind.plugin_errno?
        int32_at(Offsets::PLUGIN_ERRNO_NO)
      end
    end

    # Function that set errno. Valid for: `Errno`, `PluginErrno`.
    def error_func : String?
      if kind.errno?
        string_at(Offsets::ERRNO_FUNC)
      elsif kind.plugin_errno?
        string_at(Offsets::PLUGIN_ERRNO_FUNC)
      end
    end

    # Argument to the failing function. Valid for: `Errno`, `PluginErrno`.
    def error_arg : String?
      if kind.errno?
        string_at(Offsets::ERRNO_ARG)
      elsif kind.plugin_errno?
        string_at(Offsets::PLUGIN_ERRNO_ARG)
      end
    end

    # Name of the package that was not found. Valid for: `NotFound`.
    def pkg_name : String?
      string_at(0) if kind.not_found?
    end

    # Trigger script name. Valid for: `Trigger`.
    def trigger_name : String?
      string_at(0) if kind.trigger?
    end

    # Number of conflicting packages. Valid for: `IntegritycheckFinished`.
    def conflicting : Int32?
      int32_at(Offsets::CONFLICTING) if kind.integritycheck_finished?
    end

    # -------------------------------------------------------------------
    # Private helpers
    # -------------------------------------------------------------------

    # Returns a pointer to the union payload (byte offset 8 from struct start).
    private def payload_ptr : UInt8*
      @raw.as(UInt8*) + Offsets::PAYLOAD
    end

    private def string_at(offset : Int) : String?
      cstr = Pointer(Pointer(LibC::Char)).new((payload_ptr + offset).address).value
      cstr.null? ? nil : String.new(cstr)
    end

    private def int32_at(offset : Int) : Int32
      Pointer(Int32).new((payload_ptr + offset).address).value
    end

    private def int64_at(offset : Int) : Int64
      Pointer(Int64).new((payload_ptr + offset).address).value
    end

    private def package_at(offset : Int) : Package?
      {% if flag?(:freebsd) %}
        ptr = Pointer(LibPkg::PkgHandle).new((payload_ptr + offset).address).value
        ptr.null? ? nil : Package.new(ptr, owns: false)
      {% else %}
        nil
      {% end %}
    end
  end

  # Global event callback registration for libpkg progress and status events.
  #
  # Only one callback can be registered at a time — libpkg overwrites on
  # each `pkg_event_register` call.
  #
  # ```
  # FreeBSD::Pkg::EventCallbacks.register do |ev|
  #   case ev.kind
  #   when .install_begin? then puts "Installing #{ev.package.try(&.name)}"
  #   when .progress_tick? then print "."
  #   when .error?         then STDERR.puts ev.message
  #   end
  # end
  # ```
  module EventCallbacks
    # GC-stable class-level storage for the C callback closure.
    @@callback : Proc(FreeBSD::Pkg::Event, Nil)? = nil
    # The first exception a callback raised, until `raise_pending!`.
    @@pending : Exception? = nil

    {% if flag?(:freebsd) %}
      # A Crystal exception must not unwind through libpkg's C frames
      # (locks, sqlite state, no destructors): it is caught here, stored,
      # and re-raised by `raise_pending!` once the libpkg call returned.
      # Later events are not passed on after a failure. The non-zero
      # return value is what libpkg treats as "no" for query events.
      @@c_callback = LibPkg::PkgEventCb.new do |_data, ev_ptr|
        EventCallbacks.dispatch(FreeBSD::Pkg::Event.new(ev_ptr))
      end
    {% end %}

    # Register *block* as the global event callback. The callback fires
    # synchronously during `Jobs#apply` and other mutating operations.
    #
    # An exception raised by *block* does not cross libpkg: it is re-raised
    # when the libpkg call (`Jobs#solve`/`#apply`, `Database#update_repo`,
    # `#add`, `Pkg.ensure`) returns.
    #
    # The callback remains active until the next `register` call.
    def self.register(&block : FreeBSD::Pkg::Event ->) : Nil
      @@callback = block
      @@pending = nil
      {% if flag?(:freebsd) %}
        LibPkg.pkg_event_register(@@c_callback, Pointer(Void).null)
      {% else %}
        raise UnsupportedPlatformError.new
      {% end %}
    end

    # Re-raises (once) the exception a callback raised during the libpkg
    # call that just returned.
    def self.raise_pending! : Nil
      if ex = @@pending
        @@pending = nil
        raise ex
      end
    end

    # :nodoc: for specs: feeds *event* to the registered callback the way
    # libpkg would.
    def self.dispatch(event : FreeBSD::Pkg::Event) : Int32
      return 1 if @@pending
      begin
        @@callback.try(&.call(event))
        0
      rescue ex
        @@pending = ex
        1
      end
    end
  end
end
