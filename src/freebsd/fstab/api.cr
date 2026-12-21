module FreeBSD::Fstab
  # Reads the fstab at *path* (default `/etc/fstab`); see `Table.parse`.
  # Raises `File::NotFoundError` when it does not exist.
  def self.read(path : String = DEFAULT_PATH, *, strict : Bool = false) : Table
    Table.parse(File.read(path), strict: strict, source: path, path: path)
  end

  # Parses fstab text; see `Table.parse`.
  def self.parse(text : String, *, strict : Bool = false) : Table
    Table.parse(text, strict: strict)
  end

  # The entries of the fstab at *path*, like looping over getfsent(3).
  def self.entries(path : String = DEFAULT_PATH) : Array(Entry)
    read(path).entries
  end

  # The entry for the mount point *file* in the fstab at *path*
  # (getfsfile(3)).
  def self.find_file(file : String, path : String = DEFAULT_PATH) : Entry?
    read(path).find_file(file)
  end

  # The entry for the device *spec* in the fstab at *path* (getfsspec(3)).
  def self.find_spec(spec : String, path : String = DEFAULT_PATH) : Entry?
    read(path).find_spec(spec)
  end
end
