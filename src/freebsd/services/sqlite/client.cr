require "socket"
require "./api"

module FreeBSD::Services::Sqlite
  # A reply was cut at the server's row or byte cap and the caller did not
  # ask for that (`query`, `rows`). Use `Client#each` (a cursor) for results
  # that may be large.
  class TruncatedError < Error
  end

  # One result row with its column names.
  struct Row
    getter columns : Array(String)
    getter values : Array(Value)

    def initialize(@columns : Array(String), @values : Array(Value))
    end

    def [](index : Int) : Value
      @values[index]
    end

    def [](name : String) : Value
      @values[column_index(name)]
    end

    def []?(name : String) : Value
      (i = @columns.index(name)) ? @values[i] : nil
    end

    def string(name : String) : String
      self[name].as(String)
    end

    def string?(name : String) : String?
      self[name].as(String?)
    end

    def int(name : String) : Int64
      self[name].as(Int64)
    end

    def int?(name : String) : Int64?
      self[name].as(Int64?)
    end

    def float(name : String) : Float64
      value = self[name]
      value.is_a?(Int64) ? value.to_f64 : value.as(Float64)
    end

    def bytes(name : String) : Bytes
      self[name].as(Bytes)
    end

    def to_h : Hash(String, Value)
      @columns.zip(@values).to_h
    end

    private def column_index(name : String) : Int32
      @columns.index(name) || raise KeyError.new("no column #{name}")
    end
  end

  # Crystal ergonomics on top of the generated `Api::Client`.
  #
  # Parameters are `nil`, an `Array` (positional), a `Hash` or `NamedTuple`
  # (named) or a `Params`.
  #
  # ```
  # db = Client.new(api_client)
  # db.query("notes_by_author", {"author" => "ann"}) { |row| puts row.string("body") }
  # db.scalar("count_notes") # => 3_i64
  # db.transaction do |tx|
  #   tx.execute("add_note", ["hello", "ann"])
  # end
  # ```
  class Client
    getter api : Api::Client

    def initialize(@api : Api::Client)
    end

    # Client over a `SOCK_SEQPACKET` socket (for example the one a launcher
    # hands over), with an edge whose error budget fits a database client
    # (constraint violations are ordinary replies, not misbehaviour).
    def self.connect(socket : UNIXSocket, *, peer : String = "db", local : String = ::FreeBSD::Privsep.process_name,
                     limits : ::FreeBSD::Privsep::Limits = ::FreeBSD::Privsep::Limits.new(error_budget: 1_000_000, error_rate: 1000)) : Client
      edge = ::FreeBSD::Privsep::Edge.new(socket, peer: peer, local: local, limits: limits).start
      new(Api::Client.new(edge))
    end

    def close : Nil
      @api.close
    end

    # ---- named statements ---------------------------------------------------

    # Run a named statement; yields each row. Raises `TruncatedError` if the
    # server cut the reply at its cap.
    def query(name : String, args = nil, & : Row ->) : Nil
      result = @api.run(name, Client.params(args))
      raise TruncatedError.new("result of #{name} exceeds the server's reply cap; use #each") if result.more
      result.rows.each { |values| yield Row.new(result.columns, values) }
    end

    # All rows of a named statement.
    def rows(name : String, args = nil) : Array(Row)
      list = [] of Row
      query(name, args) { |row| list << row }
      list
    end

    # The first column of the first row (nil when there is no row).
    def scalar(name : String, args = nil) : Value
      result = @api.run(name, Client.params(args))
      result.rows.first?.try(&.first?)
    end

    # `scalar` converted to `T` (`as`; raises when the type does not match).
    def scalar(type : T.class, name : String, args = nil) : T forall T
      scalar(name, args).as(T)
    end

    # Run a (write) statement; returns changes and the last insert rowid.
    def execute(name : String, args = nil) : Result
      @api.run(name, Client.params(args))
    end

    # Stream a read statement through a cursor, `page` rows per round trip.
    def each(name : String, args = nil, page : Int32 = 100, & : Row ->) : Nil
      id = @api.open_cursor(name, Client.params(args))
      begin
        loop do
          result = @api.fetch(id, page)
          result.rows.each { |values| yield Row.new(result.columns, values) }
          break unless result.more
        end
      ensure
        @api.close_cursor(id) rescue nil
      end
    end

    # ---- ad-hoc SQL (when the server enables it) --------------------------------

    def exec(sql : String, args = nil) : Result
      @api.exec(sql, Client.params(args))
    end

    def query_sql(sql : String, args = nil, & : Row ->) : Nil
      result = exec(sql, args)
      raise TruncatedError.new("result exceeds the server's reply cap") if result.more
      result.rows.each { |values| yield Row.new(result.columns, values) }
    end

    # ---- transactions -----------------------------------------------------

    # Run the block in a transaction (`:write`, or `:read` for a consistent
    # snapshot): commit when it returns, roll back when it raises. Yields
    # `self`; the session is one per client, so everything called meanwhile
    # is part of the transaction.
    def transaction(mode : Symbol = :write, & : Client -> T) : T forall T
      @api.begin_tx(mode.to_s)
      begin
        value = yield self
        @api.commit
        value
      rescue ex
        (@api.rollback rescue nil)
        raise ex
      end
    end

    # ---- maintenance ----------------------------------------------------------

    def user_version : Int64
      @api.user_version
    end

    def checkpoint(mode : Symbol = :passive) : Checkpoint
      @api.checkpoint(mode.to_s)
    end

    def optimize : Nil
      @api.optimize
    end

    def integrity_check : Bool
      @api.integrity_check
    end

    # :nodoc:
    def self.params(args) : Params
      case args
      when Nil              then Params.none
      when Params           then args
      when String, Bytes    then Params.of(args)
      when Hash, NamedTuple then Params.named(args)
      when Enumerable       then Params.positional(args)
      else
        Params.of(args)
      end
    end
  end
end
