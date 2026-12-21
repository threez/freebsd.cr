module FreeBSD::Services::CloudInit
  # A small ISO 9660 writer for exactly what a NoCloud seed is: a flat root
  # directory with up to four files (`meta-data`, `user-data`,
  # `network-config`, `vendor-data`), the volume id `cidata` and Rock Ridge
  # names, so the guest sees the lower case names with the hyphens.
  #
  # Why not `FreeBSD::Archive::Writer.iso9660` (libarchive), which
  # `FreeBSD::CloudInit::Seed#write` uses: the libarchive ISO writer buffers
  # the image in a temporary file it opens by path, and that is refused in
  # Capsicum capability mode (`ECAPMODE`). This writer only computes bytes, so
  # the service can run after `cap_enter`.
  #
  # The layout follows what libarchive writes (and the FreeBSD `cd9660` driver
  # mounts): system area, primary volume descriptor, terminator, both path
  # tables, the root directory with SUSP `SP`/`CE` and the Rock Ridge `ER`
  # record in one continuation sector, then the files, one after another, each
  # starting at a sector.
  module Iso
    SECTOR = 2048

    # The ISO identifier of each file the seed may hold (8.3, version 1).
    # Sorted the way ISO 9660 wants directory records sorted.
    NAMES = {
      "meta-data"      => "META_DAT.;1",
      "network-config" => "NETWORK_.;1",
      "user-data"      => "USER_DAT.;1",
      "vendor-data"    => "VENDOR_D.;1",
    }

    ER_ID  = "RRIP_1991A"
    ER_DES = "THE ROCK RIDGE INTERCHANGE PROTOCOL PROVIDES SUPPORT FOR POSIX FILE SYSTEM SEMANTICS"
    ER_SRC = "PLEASE CONTACT DISC PUBLISHER FOR SPECIFIC SOURCE.  SEE PUBLISHER IDENTIFIER IN PRIMARY VOLUME DESCRIPTOR FOR CONTACT INFORMATION."

    LBA_PVD       = 16
    LBA_TERMINATE = 17
    LBA_PATH_L    = 18
    LBA_PATH_M    = 19
    LBA_ROOT      = 20
    LBA_ER        = 21
    LBA_DATA      = 22

    # The image holding *files* (a name from `NAMES` to its content).
    # `ArgumentError` for any other name or a volume id that is not 1 to 32
    # characters of `A-Z0-9_` (case is folded, so `cidata` is `CIDATA`).
    def self.build(files : Hash(String, String), *, volume_id : String = "cidata", mtime : Time = Time.utc) : Bytes
      id = volume_id.upcase
      raise ArgumentError.new("invalid volume id #{volume_id.inspect}") unless id.matches?(/\A[A-Z0-9_]{1,32}\z/)
      entries = files.keys.map do |name|
        iso = NAMES[name]? || raise ArgumentError.new("#{name.inspect} cannot be in a seed")
        {name, iso, files[name].to_slice}
      end
      entries.sort_by! { |entry| entry[1] }

      cursor = LBA_DATA
      extents = entries.map do |entry|
        start = cursor
        cursor += Math.max(1, (entry[2].size + SECTOR - 1) // SECTOR)
        start
      end
      total = cursor

      image = Bytes.new(total * SECTOR, 0_u8)
      write_pvd(image, id, total, mtime)
      terminator = sector(image, LBA_TERMINATE)
      terminator[0] = 0xff_u8
      terminator[1, 5].copy_from("CD001".to_slice)
      terminator[6] = 1_u8
      write_path_tables(image)
      write_root(image, entries, extents, mtime)
      write_er(image)
      entries.each_with_index do |entry, index|
        image[extents[index] * SECTOR, entry[2].size].copy_from(entry[2])
      end
      image
    end

    private def self.sector(image : Bytes, lba : Int) : Bytes
      image[lba * SECTOR, SECTOR]
    end

    private def self.put32(buffer : Bytes, offset : Int, value : Int) : Nil
      IO::ByteFormat::LittleEndian.encode(value.to_u32, buffer[offset, 4])
      IO::ByteFormat::BigEndian.encode(value.to_u32, buffer[offset + 4, 4])
    end

    private def self.put16(buffer : Bytes, offset : Int, value : Int) : Nil
      IO::ByteFormat::LittleEndian.encode(value.to_u16, buffer[offset, 2])
      IO::ByteFormat::BigEndian.encode(value.to_u16, buffer[offset + 2, 2])
    end

    private def self.text(buffer : Bytes, offset : Int, size : Int, value : String) : Nil
      buffer[offset, size].fill(' '.ord.to_u8)
      buffer[offset, value.bytesize].copy_from(value.to_slice)
    end

    # "YYYYMMDDHHMMSScc" and the GMT offset byte (0: UTC).
    private def self.long_date(buffer : Bytes, offset : Int, time : Time) : Nil
      stamp = time.to_utc.to_s("%Y%m%d%H%M%S") + "00"
      buffer[offset, 16].copy_from(stamp.to_slice)
      buffer[offset + 16] = 0_u8
    end

    # The 7 byte directory record date.
    private def self.short_date(time : Time) : Bytes
      utc = time.to_utc
      Bytes[(utc.year - 1900).to_u8, utc.month.to_u8, utc.day.to_u8, utc.hour.to_u8,
        utc.minute.to_u8, utc.second.to_u8, 0_u8]
    end

    private def self.write_pvd(image : Bytes, volume_id : String, total : Int, mtime : Time) : Nil
      pvd = sector(image, LBA_PVD)
      pvd[0] = 1_u8
      pvd[1, 5].copy_from("CD001".to_slice)
      pvd[6] = 1_u8
      text(pvd, 8, 32, "FREEBSD")
      text(pvd, 40, 32, volume_id)
      put32(pvd, 80, total)
      put16(pvd, 120, 1) # volume set size
      put16(pvd, 124, 1) # volume sequence number
      put16(pvd, 128, SECTOR)
      put32(pvd, 132, 10) # path table size
      IO::ByteFormat::LittleEndian.encode(LBA_PATH_L.to_u32, pvd[140, 4])
      IO::ByteFormat::BigEndian.encode(LBA_PATH_M.to_u32, pvd[148, 4])
      pvd[156, 34].copy_from(root_record(LBA_ROOT, SECTOR, mtime))
      text(pvd, 190, 128, "") # volume set
      text(pvd, 318, 128, "") # publisher
      text(pvd, 446, 128, "") # data preparer
      text(pvd, 574, 128, "") # application
      text(pvd, 702, 37, "")  # copyright file
      text(pvd, 739, 37, "")  # abstract file
      text(pvd, 776, 37, "")  # bibliographic file
      long_date(pvd, 813, mtime)
      long_date(pvd, 830, mtime)
      pvd[847, 16].fill('0'.ord.to_u8) # expiration: none
      long_date(pvd, 864, mtime)
      pvd[881] = 1_u8 # file structure version
    end

    # The 34 byte "." record that sits in the volume descriptor.
    private def self.root_record(lba : Int, size : Int, mtime : Time) : Bytes
      record = Bytes.new(34, 0_u8)
      record[0] = 34_u8
      put32(record, 2, lba)
      put32(record, 10, size)
      record[18, 7].copy_from(short_date(mtime))
      record[25] = 2_u8 # directory
      put16(record, 28, 1)
      record[32] = 1_u8 # name "\0"
      record
    end

    private def self.write_path_tables(image : Bytes) : Nil
      little = sector(image, LBA_PATH_L)
      big = sector(image, LBA_PATH_M)
      little[0] = 1_u8
      IO::ByteFormat::LittleEndian.encode(LBA_ROOT.to_u32, little[2, 4])
      IO::ByteFormat::LittleEndian.encode(1_u16, little[6, 2])
      big[0] = 1_u8
      IO::ByteFormat::BigEndian.encode(LBA_ROOT.to_u32, big[2, 4])
      IO::ByteFormat::BigEndian.encode(1_u16, big[6, 2])
    end

    # Rock Ridge PX: mode, links, uid, gid, serial number.
    private def self.px(mode : Int, links : Int, serial : Int) : Bytes
      entry = Bytes.new(44, 0_u8)
      entry[0, 2].copy_from("PX".to_slice)
      entry[2] = 44_u8
      entry[3] = 1_u8
      put32(entry, 4, mode)
      put32(entry, 12, links)
      put32(entry, 20, 0) # uid
      put32(entry, 28, 0) # gid
      put32(entry, 36, serial)
      entry
    end

    # Rock Ridge TF: modify, access and attribute time.
    private def self.tf(mtime : Time) : Bytes
      entry = Bytes.new(26, 0_u8)
      entry[0, 2].copy_from("TF".to_slice)
      entry[2] = 26_u8
      entry[3] = 1_u8
      entry[4] = 0x0e_u8
      stamp = short_date(mtime)
      3.times { |index| entry[5 + index * 7, 7].copy_from(stamp) }
      entry
    end

    private def self.simple(signature : String, flags : Int, extra : Bytes = Bytes.empty) : Bytes
      entry = Bytes.new(5 + extra.size, 0_u8)
      entry[0, 2].copy_from(signature.to_slice)
      entry[2] = entry.size.to_u8
      entry[3] = 1_u8
      entry[4] = flags.to_u8
      entry[5, extra.size].copy_from(extra)
      entry
    end

    # One directory record: *id* bytes, flags, extent, size and the system
    # use entries.
    private def self.record(id : Bytes, flags : Int, lba : Int, size : Int, mtime : Time, system_use : Array(Bytes)) : Bytes
      padding = (33 + id.size).odd? ? 1 : 0
      use_size = system_use.sum(&.size)
      total = 33 + id.size + padding + use_size
      total += 1 if total.odd? # a record has an even length
      raise ArgumentError.new("directory record too long") if total > 255
      record = Bytes.new(total, 0_u8)
      record[0] = total.to_u8
      put32(record, 2, lba)
      put32(record, 10, size)
      record[18, 7].copy_from(short_date(mtime))
      record[25] = flags.to_u8
      put16(record, 28, 1)
      record[32] = id.size.to_u8
      record[33, id.size].copy_from(id)
      offset = 33 + id.size + padding
      system_use.each do |entry|
        record[offset, entry.size].copy_from(entry)
        offset += entry.size
      end
      record
    end

    private def self.write_root(image : Bytes, entries : Array({String, String, Bytes}), extents : Array(Int32), mtime : Time) : Nil
      sp = Bytes[0x53, 0x50, 7, 1, 0xbe, 0xef, 0]
      ce = Bytes.new(28, 0_u8)
      ce[0, 2].copy_from("CE".to_slice)
      ce[2] = 28_u8
      ce[3] = 1_u8
      put32(ce, 4, LBA_ER)
      put32(ce, 12, 0)
      put32(ce, 20, er_entry.size)

      records = [] of Bytes
      records << record(Bytes[0], 2, LBA_ROOT, SECTOR, mtime,
        [sp, simple("RR", 0x81), px(0o040555, 2, LBA_ROOT), tf(mtime), ce])
      records << record(Bytes[1], 2, LBA_ROOT, SECTOR, mtime,
        [simple("RR", 0x81), px(0o040555, 2, LBA_ROOT), tf(mtime)])
      entries.each_with_index do |entry, index|
        size = entry[2].size
        lba = extents[index]
        name = simple("NM", 0, entry[0].to_slice)
        records << record(entry[1].to_slice, 0, lba, size, mtime,
          [simple("RR", 0x89), name, px(0o100444, 1, lba), tf(mtime)])
      end

      root = sector(image, LBA_ROOT)
      offset = 0
      records.each do |item|
        raise ArgumentError.new("root directory does not fit one sector") if offset + item.size > SECTOR
        root[offset, item.size].copy_from(item)
        offset += item.size
      end
    end

    # The Rock Ridge `ER` (extensions reference) entry kept in the
    # continuation sector.
    private def self.er_entry : Bytes
      size = 8 + ER_ID.bytesize + ER_DES.bytesize + ER_SRC.bytesize
      entry = Bytes.new(size, 0_u8)
      entry[0, 2].copy_from("ER".to_slice)
      entry[2] = size.to_u8
      entry[3] = 1_u8
      entry[4] = ER_ID.bytesize.to_u8
      entry[5] = ER_DES.bytesize.to_u8
      entry[6] = ER_SRC.bytesize.to_u8
      entry[7] = 1_u8
      offset = 8
      {ER_ID, ER_DES, ER_SRC}.each do |part|
        entry[offset, part.bytesize].copy_from(part.to_slice)
        offset += part.bytesize
      end
      entry
    end

    private def self.write_er(image : Bytes) : Nil
      entry = er_entry
      sector(image, LBA_ER)[0, entry.size].copy_from(entry)
    end
  end
end
