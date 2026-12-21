require "../spec_helper"
require "../../src/freebsd/casper"
require "../../src/freebsd/casper/audit_helper"

describe "audit helper token text" do
  it "refuses a NUL byte (the C string would end early and hide the rest)" do
    buffer = FreeBSD::Casper::AuditHelper::TokenBuffer.new
    expect_raises(ArgumentError, /NUL/) { buffer.text("ok\0hidden") }
    buffer.text("fine")
  end
end
