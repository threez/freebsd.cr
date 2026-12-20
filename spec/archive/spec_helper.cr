require "../spec_helper"
require "../../src/freebsd/archive"

# An IO whose reads and writes always fail.
class FailingIO < IO
  def read(slice : Bytes) : Int32
    raise IO::Error.new("boom")
  end

  def write(slice : Bytes) : Nil
    raise IO::Error.new("boom")
  end
end
