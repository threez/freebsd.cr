require "./spec_helper"

private alias R = FreeBSD::Release

# Opt-in: talks to download.freebsd.org. Run with FREEBSD_CR_NETWORK=1.
describe "FreeBSD::Release (network)" do
  it "fetches and parses the real CHECKSUM.SHA256 and sizes an image" do
    pending!("set FREEBSD_CR_NETWORK=1 to run network specs") unless ENV["FREEBSD_CR_NETWORK"]? == "1"
    image = R::Image.release("15.1", flavor: R::Flavor::CloudInit)
    begin
      sums = image.fetch_checksums(timeout: 15.seconds)
    rescue ex : R::DownloadError
      pending!("no network: #{ex.message}") if ex.status.nil?
      raise ex
    end
    sums.algorithm.should eq(R::Algorithm::Sha256)
    sums[image.file_name].hex.size.should eq(64)
    (image.size(timeout: 15.seconds) || 0).should be > 100_000_000
  end

  it "downloads a range of a real image (resume)" do
    pending!("set FREEBSD_CR_NETWORK=1 to run network specs") unless ENV["FREEBSD_CR_NETWORK"]? == "1"
    image = R::Image.release("15.1", flavor: R::Flavor::CloudInit)
    headers = HTTP::Headers{"Range" => "bytes=0-5"}
    begin
      R::Http.get(image.url, headers, timeout: 15.seconds) do |response|
        response.status_code.should eq(206)
        response.body_io.getb_to_end.should eq(Bytes[0xFD, '7'.ord, 'z'.ord, 'X'.ord, 'Z'.ord, 0])
      end
    rescue ex : R::DownloadError
      pending!("no network: #{ex.message}") if ex.status.nil?
      raise ex
    end
  end
end
