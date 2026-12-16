module FreeBSD::Netgraph
  # A value in netgraph's text message form (ng_parse): structs become
  # hashes, arrays arrays, everything else the text of the value (numbers,
  # addresses and unquoted strings stay strings).
  alias Value = String | Array(Value) | Hash(String, Value)

  # Parses a reply in ngctl's text form, as `Node#msg` returns it
  # (`"{ n=1 filter=[ { hook=\"vlan10\" vid=10 } ] }"`).
  def self.parse(text : String) : Value
    AsciiParser.new(text).parse
  end

  # :nodoc:
  class AsciiParser
    def initialize(@text : String)
      @pos = 0
    end

    def parse : Value
      skip_space
      return "" if @pos >= @text.size
      value
    end

    private def value : Value
      skip_space
      case peek
      when '{' then struct_value
      when '[' then array_value
      when '"' then quoted
      else          bare
      end
    end

    private def struct_value : Value
      @pos += 1
      result = {} of String => Value
      loop do
        skip_space
        break if eof? || peek == '}'
        key = bare
        skip_space
        expect('=')
        result[key] = value
      end
      @pos += 1 unless eof?
      result
    end

    # Arrays list values, or `index=value` for sparse arrays.
    private def array_value : Value
      @pos += 1
      result = [] of Value
      loop do
        skip_space
        break if eof? || peek == ']'
        start = @pos
        item = value
        skip_space
        if !eof? && peek == '=' && item.is_a?(String) && @text[start] != '"'
          @pos += 1
          index = item.to_i? || raise InvalidError.new("parse", "bad array index #{item.inspect}")
          element = value
          while result.size < index
            result << ""
          end
          result << element
        else
          result << item
        end
      end
      @pos += 1 unless eof?
      result
    end

    private def quoted : Value
      @pos += 1
      String.build do |io|
        until eof? || peek == '"'
          char = peek
          if char == '\\' && @pos + 1 < @text.size
            @pos += 1
            escaped = peek
            io << case escaped
            when 'n' then '\n'
            when 't' then '\t'
            when 'r' then '\r'
            else          escaped
            end
          else
            io << char
          end
          @pos += 1
        end
        @pos += 1 unless eof?
      end
    end

    private def bare : String
      start = @pos
      until eof? || peek.whitespace? || peek.in?('=', '{', '}', '[', ']')
        @pos += 1
      end
      @text[start...@pos]
    end

    private def expect(char : Char) : Nil
      raise InvalidError.new("parse", "expected #{char.inspect} at #{@pos} in #{@text.inspect}") if eof? || peek != char
      @pos += 1
    end

    private def skip_space : Nil
      while !eof? && peek.whitespace?
        @pos += 1
      end
    end

    private def peek : Char
      @text[@pos]
    end

    private def eof? : Bool
      @pos >= @text.size
    end
  end

  # Quotes a string for a text message (`"name"`).
  def self.quote(text : String) : String
    String.build do |io|
      io << '"'
      text.each_char do |char|
        case char
        when '"', '\\' then io << '\\' << char
        when '\n'      then io << "\\n"
        else                io << char
        end
      end
      io << '"'
    end
  end
end
