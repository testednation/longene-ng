#include "longene/app_library.hpp"
#include "longene/daemon.hpp"
#include "longene/ipc.hpp"
#include "longene/software_dongle.hpp"
#include "longene/trace.hpp"
#include "longene/usb_setup.hpp"

#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace longene;
namespace fs = std::filesystem;

void test_plugwine_features() {
    auto base = fs::temp_directory_path() / "plugwine-test-features";
    fs::remove_all(base);
    fs::create_directories(base);

    // 1. EnumInterfaces IPC round-trip on SoftwareDongle + daemon_handle.
    SoftwareDongle dongle("PW-TEST-1");
    dongle.plug_in();
    ipc::Message em{ipc::MessageType::EnumInterfaces, 42, 0, {}};
    auto er = dongle.handle(em);
    assert(er.status == NtStatus::Success);
    std::string body(er.payload.begin(), er.payload.end());
    assert(body.find(R"(\\.\SyntheticDongle)") != std::string::npos);
    assert(body.find("a5dcbf10-6530-11d2-901f-00c04fb951ed") != std::string::npos);
    assert(body.find("4d1e55b2-f16f-11cf-88cb-001111000030") != std::string::npos);

    DeviceWatcher watcher({}, Policy{}, nullptr);
    DeviceInfo fake_usb;
    fake_usb.vendor_id = 0x064f;
    fake_usb.product_id = 0x03e9;
    fake_usb.product = "CodeMeter-Stick";
    watcher.poll({fake_usb});
    auto dr = daemon_handle(em, watcher, nullptr);
    assert(dr.status == NtStatus::Success);
    std::string dbody(dr.payload.begin(), dr.payload.end());
    assert(dbody.find("064f:03e9") != std::string::npos);
    assert(dbody.find("CodeMeter-Stick") != std::string::npos);

    // 2. AppLibrary persistence & .desktop shortcut generation.
    AppLibrary lib(base / "apps.tsv");
    assert(lib.list().empty());
    SavedApp app;
    app.name = "My CAD Suite";
    app.exe_path = "/opt/cad/cad.exe";
    app.wine_prefix = "/home/user/.wine-cad";
    app.bridge_dlls = true;
    auto saved = lib.save(app);
    assert(saved.id == "my-cad-suite");
    assert(lib.list().size() == 1);
    auto found = lib.find("my-cad-suite");
    assert(found && found->exe_path == "/opt/cad/cad.exe" && found->bridge_dlls);

    std::string err;
    auto desk = create_app_desktop_shortcut(*found, "/usr/bin/plugwine", err, base / "apps-menu");
    assert(err.empty() && fs::exists(desk));
    {
        std::ifstream f(desk);
        std::string content((std::istreambuf_iterator<char>(f)),
                            std::istreambuf_iterator<char>());
        assert(content.find("My CAD Suite (PlugWine)") != std::string::npos);
        assert(content.find("--bridge-dlls") != std::string::npos);
        assert(content.find("/opt/cad/cad.exe") != std::string::npos);
    }
    assert(lib.remove("my-cad-suite"));
    assert(lib.list().empty());

    // 3. USB permissions & Smart Card (PC/SC CCID) inspector + dry-run actions.
    auto rules = default_udev_rules_content();
    assert(rules.find("0529") != std::string::npos);
    assert(rules.find("064f") != std::string::npos);
    assert(rules.find("uaccess") != std::string::npos);
    auto usb_st = inspect_usb_and_ccid_status();
    assert(!usb_st.usb_summary.empty());
    assert(!usb_st.pcscd_summary.empty());
    auto dry_usb = apply_usb_permissions_fix(true);
    assert(dry_usb.ok && dry_usb.message.find("Dry run") != std::string::npos);

    // 4. Sanitized diagnostic report builder.
    std::string trace = build_diagnostic_report();
    assert(trace.find("PlugWine") != std::string::npos);
    assert(trace.find("[1. Readiness]") != std::string::npos);
    assert(trace.find("[5. Licence Services]") != std::string::npos);

    fs::remove_all(base);
    std::cout << "plugwine-features: ok\n";
}
