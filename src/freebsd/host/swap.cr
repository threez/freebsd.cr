require "../sysctl"
require "./errors"

{% if flag?(:freebsd) %}
  # devname_r(3) is in libc: kept apart from `LibHostStat` so that swap
  # listing (used by zfs) does not link libdevstat, libmemstat and libkvm.
  lib LibHostSwap
    fun devname_r(dev : UInt64, type : UInt32, buf : LibC::Char*, len : LibC::Int) : LibC::Char*
  end
{% end %}

module FreeBSD::Host
  # One swap device (a row of `swapinfo`).
  record SwapDevice,
    # The device path, `"/dev/ada0p3"`.
    name : String,
    # Bytes.
    total : UInt64,
    used : UInt64 do
    def free : UInt64
      total > used ? total - used : 0_u64
    end

    def used_percent : Float64
      total.zero? ? 0.0 : used * 100.0 / total
    end
  end

  # The swap devices, as `swapinfo(8)` lists them (`vm.swap_info.N`, the
  # source of `Host.swap`); empty without swap. `Host.swap` gives the sum.
  #
  # (kvm_getswapinfo(3) reports the same devices, but its total is a few
  # pages lower than the kernel's own `nblks`, so swapinfo's numbers differ.)
  def self.swap_devices : Array(SwapDevice)
    {% if flag?(:freebsd) %}
      page = Sysctl.get_u64("vm.stats.vm.v_page_size")
      base = Sysctl.mib("vm.swap_info")
      devices = [] of SwapDevice
      index = 0
      format = IO::ByteFormat::SystemEndian
      loop do
        bytes = begin
          Sysctl.read(base + [index], "vm.swap_info.#{index}")
        rescue Sysctl::NotFoundError
          break
        end
        # struct xswdev: u_int version, dev_t dev (8, at 8), int flags,
        # int nblks, int used; sizes in pages.
        raise SystemError.new("swap_devices", "vm.swap_info.#{index}: short value (#{bytes.size} bytes)") if bytes.size < 28
        dev = format.decode(UInt64, bytes[8, 8])
        name = String.new(LibHostSwap.devname_r(dev, 0x2000_u32, Pointer(LibC::Char).malloc(256), 256) || "#NODEV".to_unsafe)
        name = "/dev/#{name}" unless name.starts_with?("/") || name.starts_with?('#')
        devices << SwapDevice.new(name, format.decode(Int32, bytes[20, 4]).to_u64 * page, format.decode(Int32, bytes[24, 4]).to_u64 * page)
        index += 1
      end
      devices
    {% else %}
      raise UnsupportedPlatformError.new
    {% end %}
  end
end
