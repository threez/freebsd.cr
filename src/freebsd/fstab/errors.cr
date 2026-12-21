module FreeBSD::Fstab
  # Base class for all fstab failures.
  class Error < Exception; end

  # A line getfsent(3) would reject (it warns and skips it): too few
  # fields, no `rw`/`ro`/`rq`/`sw`/`xx` in the options. Raised only in strict mode.
  class ParseError < Error
    getter source : String
    getter line_number : Int32
    getter line : String

    def initialize(@source : String, @line_number : Int32, @line : String, reason : String)
      super("#{@source}:#{@line_number}: #{reason}: #{@line.inspect}")
    end
  end
end
