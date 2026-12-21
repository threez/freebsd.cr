require "../../capsicum/lib_sqlite3"

module FreeBSD::Services::Sqlite
  # The SQLite C API this service uses, resolved with `dlsym(RTLD_DEFAULT)`.
  #
  # Not declared as a Crystal `lib`: the `crystal-sqlite3` shard declares the
  # same C symbols with other types, and Crystal rejects a program in which one
  # symbol has two signatures. A program may therefore use both the shard and
  # this service. The symbols are looked up lazily (the library is linked, so
  # `dlsym` needs no file access and works after `cap_enter`).
  module Native
    alias Db = Void*
    alias Stmt = Void*

    OPEN_READONLY  =      1
    OPEN_READWRITE =      2
    OPEN_CREATE    =      4
    OPEN_NOMUTEX   = 0x8000

    OK         =   0
    ERROR      =   1
    BUSY       =   5
    LOCKED     =   6
    NOMEM      =   7
    READONLY   =   8
    INTERRUPT  =   9
    TOOBIG     =  18
    CONSTRAINT =  19
    AUTH       =  23
    ROW        = 100
    DONE       = 101

    TYPE_INTEGER = 1
    TYPE_FLOAT   = 2
    TYPE_TEXT    = 3
    TYPE_BLOB    = 4
    TYPE_NULL    = 5

    DBCONFIG_ENABLE_FKEY           = 1002
    DBCONFIG_ENABLE_TRIGGER        = 1003
    DBCONFIG_ENABLE_FTS3_TOKENIZER = 1004
    DBCONFIG_ENABLE_LOAD_EXTENSION = 1005
    DBCONFIG_DEFENSIVE             = 1010
    DBCONFIG_ENABLE_VIEW           = 1015
    DBCONFIG_TRUSTED_SCHEMA        = 1017

    CHECKPOINT_PASSIVE  = 0
    CHECKPOINT_FULL     = 1
    CHECKPOINT_RESTART  = 2
    CHECKPOINT_TRUNCATE = 3

    UTF8      = 1_u8
    TRANSIENT = Pointer(Void).new(-1.to_u64!)

    LIMIT_LENGTH              =  0
    LIMIT_SQL_LENGTH          =  1
    LIMIT_COLUMN              =  2
    LIMIT_EXPR_DEPTH          =  3
    LIMIT_COMPOUND_SELECT     =  4
    LIMIT_VDBE_OP             =  5
    LIMIT_FUNCTION_ARG        =  6
    LIMIT_ATTACHED            =  7
    LIMIT_LIKE_PATTERN_LENGTH =  8
    LIMIT_VARIABLE_NUMBER     =  9
    LIMIT_TRIGGER_DEPTH       = 10

    # Authorizer action codes (`sqlite3.h`).
    module Action
      CREATE_INDEX        =  1
      CREATE_TABLE        =  2
      CREATE_TEMP_INDEX   =  3
      CREATE_TEMP_TABLE   =  4
      CREATE_TEMP_TRIGGER =  5
      CREATE_TEMP_VIEW    =  6
      CREATE_TRIGGER      =  7
      CREATE_VIEW         =  8
      DELETE              =  9
      DROP_INDEX          = 10
      DROP_TABLE          = 11
      DROP_TEMP_INDEX     = 12
      DROP_TEMP_TABLE     = 13
      DROP_TEMP_TRIGGER   = 14
      DROP_TEMP_VIEW      = 15
      DROP_TRIGGER        = 16
      DROP_VIEW           = 17
      INSERT              = 18
      PRAGMA              = 19
      READ                = 20
      SELECT              = 21
      TRANSACTION         = 22
      UPDATE              = 23
      ATTACH              = 24
      DETACH              = 25
      ALTER_TABLE         = 26
      REINDEX             = 27
      ANALYZE             = 28
      CREATE_VTABLE       = 29
      DROP_VTABLE         = 30
      FUNCTION            = 31
      SAVEPOINT           = 32
      RECURSIVE           = 33
    end

    AUTH_OK     = 0
    AUTH_DENY   = 1
    AUTH_IGNORE = 2

    # C callback shapes. Both are passed as plain function pointers (no
    # closure data); the connection travels in the user-data argument.
    alias AuthorizerFn = (Void*, Int32, UInt8*, UInt8*, UInt8*, UInt8*) -> Int32
    alias ProgressFn = (Void*) -> Int32

    # Resolve `sqlite3_<name>` on first use and call it with the given types.
    private macro native(name, args, ret)
      @@fn_{{ name.id }} : Proc({{ args.splat }}, {{ ret }})?

      def self.{{ name.id }}({% for a, i in args %}a{{ i }} : {{ a }}, {% end %}) : {{ ret }}
        fn = @@fn_{{ name.id }} ||= Proc({{ args.splat }}, {{ ret }}).new(symbol({{ "sqlite3_" + name.id.stringify }}), Pointer(Void).null)
        fn.call({% for a, i in args %}a{{ i }}{% if i < args.size - 1 %}, {% end %}{% end %})
      end
    end

    # :nodoc:
    # Look `name` up in the global namespace. Referencing the VFS binding
    # makes sure `libsqlite3` is linked into the program.
    def self.symbol(name : String) : Void*
      {% if flag?(:freebsd) || flag?(:dragonfly) %}
        LibSQLite3.sqlite3_vfs_find(Pointer(LibC::Char).null)
        ptr = LibC.dlsym(LibC::RTLD_DEFAULT, name)
        raise "libsqlite3 symbol #{name} not found" if ptr.null?
        ptr
      {% else %}
        raise "the sqlite service needs FreeBSD"
      {% end %}
    end

    native open_v2, {Pointer(UInt8), Pointer(Db), Int32, Pointer(UInt8)}, Int32
    native close_v2, {Db}, Int32
    native extended_result_codes, {Db, Int32}, Int32
    native errcode, {Db}, Int32
    native extended_errcode, {Db}, Int32
    native errmsg, {Db}, Pointer(UInt8)
    native busy_timeout, {Db, Int32}, Int32
    native limit, {Db, Int32, Int32}, Int32
    native hard_heap_limit64, {Int64}, Int64
    native db_config, {Db, Int32, Int32, Pointer(Int32)}, Int32
    native set_authorizer, {Db, Pointer(Void), Pointer(Void)}, Int32
    native progress_handler, {Db, Int32, Pointer(Void), Pointer(Void)}, Nil
    native prepare_v3, {Db, Pointer(UInt8), Int32, UInt32, Pointer(Stmt), Pointer(Pointer(UInt8))}, Int32
    native step, {Stmt}, Int32
    native reset, {Stmt}, Int32
    native finalize, {Stmt}, Int32
    native stmt_readonly, {Stmt}, Int32
    native bind_null, {Stmt, Int32}, Int32
    native bind_int64, {Stmt, Int32, Int64}, Int32
    native bind_double, {Stmt, Int32, Float64}, Int32
    native bind_text64, {Stmt, Int32, Pointer(UInt8), UInt64, Pointer(Void), UInt8}, Int32
    native bind_blob64, {Stmt, Int32, Pointer(UInt8), UInt64, Pointer(Void)}, Int32
    native bind_zeroblob, {Stmt, Int32, Int32}, Int32
    native bind_parameter_count, {Stmt}, Int32
    native bind_parameter_index, {Stmt, Pointer(UInt8)}, Int32
    native column_count, {Stmt}, Int32
    native column_name, {Stmt, Int32}, Pointer(UInt8)
    native column_type, {Stmt, Int32}, Int32
    native column_int64, {Stmt, Int32}, Int64
    native column_double, {Stmt, Int32}, Float64
    native column_text, {Stmt, Int32}, Pointer(UInt8)
    native column_blob, {Stmt, Int32}, Pointer(UInt8)
    native column_bytes, {Stmt, Int32}, Int32
    native last_insert_rowid, {Db}, Int64
    native changes64, {Db}, Int64
    native get_autocommit, {Db}, Int32
    native wal_checkpoint_v2, {Db, Pointer(UInt8), Int32, Pointer(Int32), Pointer(Int32)}, Int32
    native exec, {Db, Pointer(UInt8), Pointer(Void), Pointer(Void), Pointer(Pointer(UInt8))}, Int32
    native free, {Pointer(Void)}, Nil
    native interrupt, {Db}, Nil
  end
end
