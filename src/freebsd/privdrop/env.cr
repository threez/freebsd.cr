module FreeBSD::Privdrop
  # Utilities for scrubbing dangerous environment variables before or after
  # a privilege drop. Uses Crystal's `ENV` — no FFI, no platform dependency.
  module Env
    # Variables that are silently removed if present.
    DANGEROUS_VARS = %w[
      LD_PRELOAD
      LD_LIBRARY_PATH
      LD_LIBMAP
      LD_DEBUG
      LD_ELF_HINTS_PATH
      DYLD_INSERT_LIBRARIES
      DYLD_LIBRARY_PATH
      IFS
      CDPATH
      ENV
      BASH_ENV
      MALLOC_CONF
      MALLOC_OPTIONS
      LOCALDOMAIN
      RES_OPTIONS
      HOSTALIASES
      NLSPATH
      PATH_LOCALE
    ]

    # Every variable with one of these prefixes is removed too: rtld(1) reads
    # a whole family (`LD_LIBRARY_PATH_FDS`, `LD_PRELOAD_FDS`, `LD_32_*`,
    # `LD_BIND_NOW`, `LD_TRACE_LOADED_OBJECTS`, ...), a list of names goes stale.
    DANGEROUS_PREFIXES = %w[LD_ DYLD_]

    # PATH is reset to this safe value rather than removed entirely.
    SAFE_PATH = "/usr/bin:/bin"

    # Remove all known-dangerous variables and reset PATH to `SAFE_PATH`.
    # Returns the names of variables that were actually present and removed.
    def self.scrub : Array(String)
      removed = [] of String
      DANGEROUS_VARS.each do |name|
        removed << name if ENV.delete(name)
      end
      ENV.keys.each do |name|
        next unless DANGEROUS_PREFIXES.any? { |prefix| name.starts_with?(prefix) }
        removed << name if ENV.delete(name)
      end
      ENV["PATH"] = SAFE_PATH
      removed
    end

    # Strict variant for a program that execs helpers after dropping
    # privilege: removes every variable except those named in *keep* and sets
    # PATH to `SAFE_PATH` (an allow-list cannot go stale like `scrub`).
    # Returns the names removed.
    def self.keep_only(keep : Enumerable(String) = %w[TERM LANG LC_ALL TZ]) : Array(String)
      removed = [] of String
      ENV.keys.each do |name|
        next if keep.includes?(name) && name != "PATH"
        removed << name if ENV.delete(name)
      end
      ENV["PATH"] = SAFE_PATH
      removed
    end

    # Remove a single environment variable by name. Returns true if it existed.
    def self.delete(name : String) : Bool
      !ENV.delete(name).nil?
    end

    # Reset PATH to `SAFE_PATH`. Returns the previous value (or nil if unset).
    def self.reset_path : String?
      old = ENV["PATH"]?
      ENV["PATH"] = SAFE_PATH
      old
    end
  end
end
