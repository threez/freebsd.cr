require "./spec_helper"
require "file_utils"

# Checks the mirrored kld_file_stat / module_stat / kld_sym_lookup structs
# and constants against the system headers.
describe "FreeBSD::Kld kernel interface layout" do
  it "matches <sys/linker.h> and <sys/module.h>" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% else %}
      cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
      pending!("no C compiler") unless cc
      dir = File.tempname("crkld_layout")
      Dir.mkdir_p(dir)
      begin
        source = File.join(dir, "probe.c")
        binary = File.join(dir, "probe")
        File.write(source, <<-'C')
          #include <sys/param.h>
          #include <sys/linker.h>
          #include <sys/module.h>
          #include <stdio.h>
          #include <stddef.h>
          #define S(n, t) printf("%s %zu\n", n, sizeof(struct t))
          #define O(n, t, f) printf("%s %zu\n", n, offsetof(struct t, f))
          #define I(x) printf("%s %ld\n", #x, (long)(x))
          int main(void) {
            S("KFS.SIZE", kld_file_stat); O("KFS.NAME", kld_file_stat, name); O("KFS.REFS", kld_file_stat, refs);
            O("KFS.ID", kld_file_stat, id); O("KFS.ADDRESS", kld_file_stat, address); O("KFS.SIZEF", kld_file_stat, size);
            O("KFS.PATHNAME", kld_file_stat, pathname);
            S("MS.SIZE", module_stat); O("MS.NAME", module_stat, name); O("MS.REFS", module_stat, refs);
            O("MS.ID", module_stat, id); O("MS.DATA", module_stat, data);
            S("KSL.SIZE", kld_sym_lookup); O("KSL.SYMNAME", kld_sym_lookup, symname);
            O("KSL.SYMVALUE", kld_sym_lookup, symvalue); O("KSL.SYMSIZE", kld_sym_lookup, symsize);
            I(MAXPATHLEN); I(MAXMODNAME); I(LINKER_UNLOAD_NORMAL); I(LINKER_UNLOAD_FORCE); I(KLDSYM_LOOKUP);
            return 0;
          }
          C
        Process.run(cc, [source, "-o", binary], error: STDERR).success?.should be_true
        lines = `#{binary}`.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_i64} }
        {
          "KFS.SIZE"             => sizeof(LibKld::KldFileStat),
          "KFS.NAME"             => offsetof(LibKld::KldFileStat, @name),
          "KFS.REFS"             => offsetof(LibKld::KldFileStat, @refs),
          "KFS.ID"               => offsetof(LibKld::KldFileStat, @id),
          "KFS.ADDRESS"          => offsetof(LibKld::KldFileStat, @address),
          "KFS.SIZEF"            => offsetof(LibKld::KldFileStat, @size),
          "KFS.PATHNAME"         => offsetof(LibKld::KldFileStat, @pathname),
          "MS.SIZE"              => sizeof(LibKld::ModuleStat),
          "MS.NAME"              => offsetof(LibKld::ModuleStat, @name),
          "MS.REFS"              => offsetof(LibKld::ModuleStat, @refs),
          "MS.ID"                => offsetof(LibKld::ModuleStat, @id),
          "MS.DATA"              => offsetof(LibKld::ModuleStat, @data),
          "KSL.SIZE"             => sizeof(LibKld::KldSymLookup),
          "KSL.SYMNAME"          => offsetof(LibKld::KldSymLookup, @symname),
          "KSL.SYMVALUE"         => offsetof(LibKld::KldSymLookup, @symvalue),
          "KSL.SYMSIZE"          => offsetof(LibKld::KldSymLookup, @symsize),
          "MAXPATHLEN"           => LibKld::MAXPATHLEN,
          "MAXMODNAME"           => LibKld::MAXMODNAME,
          "LINKER_UNLOAD_NORMAL" => LibKld::LINKER_UNLOAD_NORMAL,
          "LINKER_UNLOAD_FORCE"  => LibKld::LINKER_UNLOAD_FORCE,
          "KLDSYM_LOOKUP"        => LibKld::KLDSYM_LOOKUP,
        }.each { |key, value| {key, lines[key]}.should eq({key, value.to_i64}) }
      ensure
        FileUtils.rm_rf(dir)
      end
    {% end %}
  end
end
