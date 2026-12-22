module FreeBSD::Services::Console
  # A fixed-size byte ring: keeps the newest `capacity` bytes and counts all
  # that ever went through.
  class Ring
    getter capacity : Int32
    getter total : Int64 = 0_i64

    def initialize(@capacity : Int32)
      @buffer = Bytes.new(@capacity)
      @size = 0
      @start = 0
    end

    def size : Int32
      @size
    end

    def write(data : Bytes) : Nil
      @total += data.size
      data = data[data.size - @capacity, @capacity] if data.size > @capacity
      data.each do |byte|
        if @size < @capacity
          @buffer[(@start + @size) % @capacity] = byte
          @size += 1
        else
          @buffer[@start] = byte
          @start = (@start + 1) % @capacity
        end
      end
    end

    # The kept bytes, oldest first.
    def to_slice : Bytes
      result = Bytes.new(@size)
      @size.times { |i| result[i] = @buffer[(@start + i) % @capacity] }
      result
    end

    # The last *count* bytes (fewer when less is kept).
    def tail(count : Int) : Bytes
      all = to_slice
      count >= all.size ? all : all[all.size - count, count]
    end

    # What came in after the byte count *position* (as `total` was then),
    # as far as it is still kept.
    def since(position : Int64) : Bytes
      tail({@total - position, 0_i64}.max)
    end
  end

  # Removes terminal escape sequences from console output: CSI (`ESC [ …`),
  # OSC (`ESC ] … BEL` or `ESC \`, window titles), other two-byte escapes, and
  # stray control characters except newline, carriage return and tab.
  module Stripper
    # With *normalize*, line ends become `\n` (`\r\n` and a bare `\r`) and runs
    # of blank lines shrink to one.
    def self.strip(bytes : Bytes, normalize : Bool = false) : String
      text = strip_escapes(bytes)
      normalize ? text.gsub("\r\n", "\n").gsub('\r', '\n').gsub(/\n{3,}/, "\n\n") : text
    end

    private def self.strip_escapes(bytes : Bytes) : String
      buf = IO::Memory.new
      i = 0
      while i < bytes.size
        byte = bytes[i]
        if byte == 0x1b
          i = skip_escape(bytes, i + 1)
        else
          buf.write_byte(byte) if printable?(byte)
          i += 1
        end
      end
      String.new(buf.to_slice).scrub
    end

    private def self.printable?(byte : UInt8) : Bool
      return false if byte == 0x7f
      byte >= 0x20 || byte == '\n'.ord || byte == '\r'.ord || byte == '\t'.ord
    end

    # Index after the escape sequence whose introducer (after ESC) is at *i*.
    private def self.skip_escape(bytes : Bytes, i : Int32) : Int32
      return i if i >= bytes.size
      case bytes[i]
      when '['.ord                                     then skip_csi(bytes, i + 1)
      when ']'.ord                                     then skip_osc(bytes, i + 1)
      when '('.ord, ')'.ord, '*'.ord, '+'.ord, '#'.ord then i + 2 # charset selection etc.: one more byte
      else                                                  i + 1
      end
    end

    # CSI: parameters and intermediates 0x20-0x3f, then a final byte 0x40-0x7e.
    private def self.skip_csi(bytes : Bytes, i : Int32) : Int32
      while i < bytes.size && (0x20 <= bytes[i] <= 0x3f)
        i += 1
      end
      i < bytes.size && (0x40 <= bytes[i] <= 0x7e) ? i + 1 : i
    end

    # OSC: up to BEL or ST (`ESC \`).
    private def self.skip_osc(bytes : Bytes, i : Int32) : Int32
      while i < bytes.size
        return i + 1 if bytes[i] == 0x07
        return i + 2 if bytes[i] == 0x1b && i + 1 < bytes.size && bytes[i + 1] == '\\'.ord
        i += 1
      end
      i
    end
  end
end
