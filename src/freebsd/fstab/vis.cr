module FreeBSD::Fstab
  # The vis(3) encoding of the spec and file fields, which lets them hold
  # spaces and tabs (fstab(5): decoded by strunvis(3)).
  module Vis
    # Decodes backslash escapes: `\040` (octal, one to three digits),
    # `\\`, `\n`, `\t`, `\s`, `\a`, `\b`, `\f`, `\r` and `\v`. An unknown
    # escape keeps its backslash.
    def self.decode(text : String) : String
      return text unless text.includes?('\\')
      bytes = text.to_slice
      buf = IO::Memory.new(bytes.size)
      i = 0
      while i < bytes.size
        if bytes[i] != '\\'.ord || i + 1 >= bytes.size
          buf.write_byte(bytes[i])
          i += 1
        elsif octal?(bytes[i + 1])
          i = decode_octal(bytes, i + 1, buf)
        else
          if escaped = ESCAPES[bytes[i + 1].chr]?
            buf.write_byte(escaped)
          else
            buf.write_byte(bytes[i])
            buf.write_byte(bytes[i + 1])
          end
          i += 2
        end
      end
      String.new(buf.to_slice)
    end

    private ESCAPES = {
      '\\' => '\\'.ord.to_u8, 'n' => '\n'.ord.to_u8, 't' => '\t'.ord.to_u8, 's' => ' '.ord.to_u8,
      'a' => 7_u8, 'b' => 8_u8, 'f' => 12_u8, 'r' => '\r'.ord.to_u8, 'v' => 11_u8,
    }

    private def self.octal?(byte : UInt8) : Bool
      byte >= '0'.ord && byte <= '7'.ord
    end

    # Writes the byte of the octal digits at *from* (up to three); returns
    # the index after them.
    private def self.decode_octal(bytes : Bytes, from : Int32, buf : IO) : Int32
      value = 0
      j = from
      while j < bytes.size && j < from + 3 && octal?(bytes[j])
        value = value * 8 + (bytes[j] - '0'.ord)
        j += 1
      end
      buf.write_byte((value & 0xff).to_u8)
      j
    end

    # Encodes what would split a field (blanks, newlines), the backslash,
    # control bytes and a leading `#` (which would turn the line into a
    # comment) as `\NNN` octal escapes; everything else stays.
    def self.encode(text : String) : String
      return text unless text.starts_with?('#') || text.each_byte.any? { |b| b <= 0x20 || b == 0x7f || b == '\\'.ord }
      String.build do |io|
        text.each_byte.with_index do |b, i|
          if b <= 0x20 || b == 0x7f || b == '\\'.ord || (i == 0 && b == '#'.ord)
            io << '\\' << b.to_s(8).rjust(3, '0')
          else
            io.write_byte(b)
          end
        end
      end
    end
  end
end
