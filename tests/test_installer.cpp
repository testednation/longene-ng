#include "longene/installer.hpp"
#include <cassert>
#include <iostream>
using namespace longene;

static std::vector<uint8_t> bytes_of(const std::string& s) {
    return {s.begin(), s.end()};
}

void test_installer() {
    // Service runtime (Sentinel/CodeMeter style).
    auto svc = analyze_installer(
        bytes_of("MZ....Nullsoft Install System....hasplms.exe aksusbd.sys"),
        "HASPUserSetup.exe");
    assert(svc.kind == "NSIS installer");
    assert(svc.verdict == InstallerVerdict::ServiceRuntime);

    // INF package inside a zip.
    std::vector<uint8_t> zip = {'P', 'K', 3, 4};
    auto payload = bytes_of("....guardant.inf....grdkey.sys....grdkey.cat....");
    zip.insert(zip.end(), payload.begin(), payload.end());
    auto inf = analyze_installer(zip, "drivers.zip");
    assert(inf.kind == "ZIP archive");
    assert(inf.verdict == InstallerVerdict::InfPackage);
    assert(inf.embedded_files.size() == 3);

    // Driverless/HID family.
    auto hid = analyze_installer(
        bytes_of("MZ....This dongle is driverless, HID mode, no driver needed"),
        "setup.exe");
    assert(hid.verdict == InstallerVerdict::DriverlessHid);

    // MSI with no visible payload.
    std::vector<uint8_t> msi = {0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1};
    auto m = analyze_installer(msi, "GrdDriversEN.msi");
    assert(m.kind == "MSI package");
    assert(m.verdict == InstallerVerdict::InstallerOnly);

    // Garbage is called garbage.
    auto junk = analyze_installer(bytes_of("hello world"), "notes.txt");
    assert(junk.verdict == InstallerVerdict::Unknown);
    std::cout << "installer: ok\n";
}
