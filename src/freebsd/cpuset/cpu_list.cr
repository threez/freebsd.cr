module FreeBSD::Cpuset
  # CPU and memory domain numbers are 0..1023 (the fixed `cpuset_t` size).
  MAX_CPUS = 1024
  # A cpuset(1) list longer than this is refused before it is parsed.
  MAX_LIST_LENGTH = 4096

  # What methods taking CPUs (or domains) accept: a number, a range, a list
  # of numbers, or a cpuset(1) list string like `"0-3,6"`.
  alias CPUs = Int32 | Range(Int32, Int32) | Array(Int32) | Set(Int32) | String

  # Converts the forms of `CPUs` into a sorted list without duplicates.
  #
  # ```
  # FreeBSD::Cpuset.list("0-3,6") # => [0, 1, 2, 3, 6]
  # FreeBSD::Cpuset.list(2..4)    # => [2, 3, 4]
  # ```
  def self.list(cpus : CPUs) : Array(Int32)
    numbers = case cpus
              in Int then [cpus.to_i32]
              in Range
                # Bounds first: expanding `0..2147483647` would allocate gigabytes.
                last = cpus.exclusive? ? cpus.end - 1 : cpus.end
                if last >= cpus.begin && (cpus.begin < 0 || last >= MAX_CPUS)
                  raise ArgumentError.new("CPU and domain numbers are 0..#{MAX_CPUS - 1}: #{cpus}")
                end
                cpus.to_a
              in String                   then parse_list(cpus)
              in Array(Int32), Set(Int32) then cpus.to_a
              end
    numbers.each do |number|
      raise ArgumentError.new("CPU and domain numbers are 0..#{MAX_CPUS - 1}: #{number}") unless 0 <= number < MAX_CPUS
    end
    numbers.uniq.sort!
  end

  # Formats a list the way cpuset(1) prints it: `[0, 1, 2, 3, 6]` ->
  # `"0-3,6"`.
  def self.format(cpus : Enumerable(Int32)) : String
    sorted = cpus.to_a.uniq.sort!
    String.build do |io|
      index = 0
      while index < sorted.size
        first = sorted[index]
        last = first
        while index + 1 < sorted.size && sorted[index + 1] == last + 1
          index += 1
          last = sorted[index]
        end
        io << ',' unless io.empty?
        io << first
        io << (last == first + 1 ? ',' : '-') << last if last > first
        index += 1
      end
    end
  end

  private def self.parse_list(text : String) : Array(Int32)
    raise ArgumentError.new("CPU list is longer than #{MAX_LIST_LENGTH} bytes") if text.bytesize > MAX_LIST_LENGTH
    text.split(',').flat_map do |part|
      part = part.strip
      if match = part.match(/\A(\d+)-(\d+)\z/)
        # Digit strings that do not fit an Int32 are out of range, too.
        first, last = match[1].to_i32?, match[2].to_i32?
        raise ArgumentError.new("CPU and domain numbers are 0..#{MAX_CPUS - 1}: #{part.inspect}") unless first && last && first < MAX_CPUS && last < MAX_CPUS
        raise ArgumentError.new("backwards CPU range #{part.inspect}") if last < first
        (first..last).to_a
      elsif number = part.to_i?
        [number]
      else
        raise ArgumentError.new("not a CPU list: #{text.inspect}")
      end
    end
  end

  # Bit-mask helpers.
  # :nodoc:
  def self.to_mask(numbers : Array(Int32), bits : Int32) : Array(UInt64)
    mask = Array(UInt64).new(bits // 64, 0_u64)
    numbers.each do |number|
      raise ArgumentError.new("#{number} is beyond the #{bits}-bit mask") if number >= bits
      mask[number // 64] |= 1_u64 << (number % 64)
    end
    mask
  end

  # :nodoc:
  def self.from_mask(mask : Array(UInt64)) : Array(Int32)
    numbers = [] of Int32
    mask.each_with_index do |word, index|
      64.times { |bit| numbers << index * 64 + bit if word.bit(bit) == 1 }
    end
    numbers
  end
end
