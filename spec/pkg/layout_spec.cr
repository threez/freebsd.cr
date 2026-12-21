require "../spec_helper"
require "file_utils"

private alias Off = FreeBSD::Pkg::Event::Offsets

# Compares the mirrored pkg_event_t values and the pkg_event payload offsets
# with the installed <pkg.h>, by compiling and running a small C probe.
describe "FreeBSD::Pkg event ABI" do
  it "matches /usr/local/include/pkg.h (pkg_event_t values and payload offsets)" do
    {% unless flag?(:freebsd) %}
      pending!("FreeBSD only")
    {% else %}
      cc = ["/usr/bin/cc", "/usr/bin/clang"].find { |path| File::Info.executable?(path) }
      pending!("no C compiler") unless cc
      pending!("pkg.h is not installed") unless File.exists?("/usr/local/include/pkg.h")
      # The events whose C names do not follow the CamelCase spelling.
      special = {"NoRemoteDb" => "NOREMOTEDB", "NoLocalDb" => "NOLOCALDB", "NewpkgVersion" => "NEWPKGVERSION"}
      names = FreeBSD::Pkg::Event::Kind.names
      cname = ->(name : String) { "PKG_EVENT_" + (special[name]? || name.underscore.upcase) }
      dir = File.tempname("crpkg_layout")
      Dir.mkdir_p(dir)
      begin
        source = File.join(dir, "probe.c")
        binary = File.join(dir, "probe")
        events = names.map { |name| %(  printf("EV.#{name} %ld\\n", (long)#{cname.call(name)});) }.join("\n")
        File.write(source, <<-C)
          #include <sys/types.h>
          #include <stdbool.h>
          #include <stdint.h>
          #include <stdio.h>
          #include <stddef.h>
          #include <pkg.h>
          #define O(n, f) printf("%s %zu\\n", n, offsetof(struct pkg_event, f))
          int main(void) {
          #{events}
            printf("EV.LAST %ld\\n", (long)PKG_EVENT_LAST);
            printf("EV.SIZEOF %zu\\n", sizeof(pkg_event_t));
            O("PAYLOAD", e_errno);
            O("ERRNO_FUNC", e_errno.func); O("ERRNO_ARG", e_errno.arg); O("ERRNO_NO", e_errno.no);
            O("PLUGIN_ERRNO_FUNC", e_plugin_errno.func); O("PLUGIN_ERRNO_ARG", e_plugin_errno.arg);
            O("PLUGIN_ERRNO_NO", e_plugin_errno.no);
            O("UPDATE_TOTAL", e_upd_add.total); O("UPDATE_DONE", e_upd_add.done);
            O("UPDATE_REMOVE_TOTAL", e_upd_remove.total); O("UPDATE_REMOVE_DONE", e_upd_remove.done);
            O("DEBUG_LEVEL", e_debug.level); O("DEBUG_MSG", e_debug.msg);
            O("PLUGIN_INFO_MSG", e_plugin_info.msg); O("PLUGIN_ERROR_MSG", e_plugin_error.msg);
            O("PROGRESS_CURRENT", e_progress_tick.current); O("PROGRESS_TOTAL", e_progress_tick.total);
            O("PACKAGE", e_install_finished.pkg); O("OLD_PACKAGE", e_install_finished.old);
            O("UPGRADE_NEW", e_upgrade_begin.n); O("UPGRADE_OLD", e_upgrade_begin.o);
            O("UPGRADE_FINISHED_NEW", e_upgrade_finished.n); O("UPGRADE_FINISHED_OLD", e_upgrade_finished.o);
            O("CONFLICTING", e_integrity_finished.conflicting);
            O("NOTICE_MSG", e_pkg_notice.msg); O("ERROR_MSG", e_pkg_error.msg);
            O("PROGRESS_START_MSG", e_progress_start.msg); O("MESSAGE_MSG", e_pkg_message.msg);
            O("FETCHING_URL", e_fetching.url); O("REMOTEDB_REPO", e_remotedb.repo);
            O("NOT_FOUND_NAME", e_not_found.pkg_name); O("TRIGGER_NAME", e_trigger.name);
            O("ALREADY_INSTALLED_PKG", e_already_installed.pkg); O("PKG_FETCHING_PKG", e_pkg_fetching.pkg);
            return 0;
          }
          C
        compile = Process.run(cc, ["-I/usr/local/include", source, "-o", binary], error: STDERR)
        compile.success?.should be_true
        probe = IO::Memory.new
        Process.run(binary, output: probe).success?.should be_true
        values = probe.to_s.lines.to_h { |line| key, value = line.split(' ', 2); {key, value.to_i64} }

        # Every event the C enum has is mirrored, with the same number.
        names.each do |name|
          {name, values["EV.#{name}"]}.should eq({name, FreeBSD::Pkg::Event::Kind.parse(name).value.to_i64})
        end
        names.size.should eq(values["EV.LAST"] - 0)
        values["EV.SIZEOF"].should eq(sizeof(Int32))

        payload = values["PAYLOAD"]
        Off::PAYLOAD.to_i64.should eq(payload)
        {
          "ERRNO_FUNC"            => Off::ERRNO_FUNC,
          "ERRNO_ARG"             => Off::ERRNO_ARG,
          "ERRNO_NO"              => Off::ERRNO_NO,
          "PLUGIN_ERRNO_FUNC"     => Off::PLUGIN_ERRNO_FUNC,
          "PLUGIN_ERRNO_ARG"      => Off::PLUGIN_ERRNO_ARG,
          "PLUGIN_ERRNO_NO"       => Off::PLUGIN_ERRNO_NO,
          "UPDATE_TOTAL"          => Off::UPDATE_TOTAL,
          "UPDATE_DONE"           => Off::UPDATE_DONE,
          "UPDATE_REMOVE_TOTAL"   => Off::UPDATE_TOTAL,
          "UPDATE_REMOVE_DONE"    => Off::UPDATE_DONE,
          "DEBUG_LEVEL"           => Off::DEBUG_LEVEL,
          "DEBUG_MSG"             => Off::DEBUG_MSG,
          "PLUGIN_INFO_MSG"       => Off::PLUGIN_MSG,
          "PLUGIN_ERROR_MSG"      => Off::PLUGIN_MSG,
          "PROGRESS_CURRENT"      => Off::PROGRESS_CURRENT,
          "PROGRESS_TOTAL"        => Off::PROGRESS_TOTAL,
          "PACKAGE"               => Off::PACKAGE,
          "OLD_PACKAGE"           => Off::OLD_PACKAGE,
          "UPGRADE_NEW"           => Off::NEW_PACKAGE,
          "UPGRADE_OLD"           => Off::OLD_PACKAGE,
          "UPGRADE_FINISHED_NEW"  => Off::NEW_PACKAGE,
          "UPGRADE_FINISHED_OLD"  => Off::OLD_PACKAGE,
          "CONFLICTING"           => Off::CONFLICTING,
          "NOTICE_MSG"            => 0,
          "ERROR_MSG"             => 0,
          "PROGRESS_START_MSG"    => 0,
          "MESSAGE_MSG"           => 0,
          "FETCHING_URL"          => 0,
          "REMOTEDB_REPO"         => 0,
          "NOT_FOUND_NAME"        => 0,
          "TRIGGER_NAME"          => 0,
          "ALREADY_INSTALLED_PKG" => 0,
          "PKG_FETCHING_PKG"      => 0,
        }.each { |key, expected| {key, values[key] - payload}.should eq({key, expected.to_i64}) }
      ensure
        FileUtils.rm_rf(dir)
      end
    {% end %}
  end
end
