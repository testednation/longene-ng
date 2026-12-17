#include "longene/inf.hpp"
#include "longene/sha256.hpp"
#include "longene/store.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
using namespace longene;
namespace fs = std::filesystem;

static const char* kSampleInf = R"INF(
; Synthetic dongle driver -- comment line
[Version]
Signature="$WINDOWS NT$"
Class=USBDevice
ClassGuid={88bae032-5a81-49f0-bc3d-a4ff138216d6}
Provider=%ProviderName%
DriverVer=01/15/2026,2.4.1.0
CatalogFile=synthdongle.cat

[Manufacturer]
%ProviderName%=Models,NTamd64

[Models.NTamd64]
%DeviceDesc%=Install, USB\VID_0529&PID_0001, USB\VID_0529&PID_0002&MI_00

[Install.NTamd64]
CopyFiles=DriverFiles
AddReg=Install.AddReg

[Install.NTamd64.Services]
AddService=SynthDongle,0x00000002,ServiceSection

[Install.NTamd64.Wdf]
KmdfService=SynthDongle, KmdfSection

[DriverFiles]
synthdongle.sys

[ServiceSection]
DisplayName=%ServiceDesc%
ServiceBinary=%12%\synthdongle.sys
ServiceType=1
StartType=3

[Strings]
ProviderName="Synthetic Devices Ltd"
DeviceDesc="Synthetic Licence Dongle"
ServiceDesc="Synthetic Dongle Driver"
)INF";

static void write_file(const fs::path& p, const std::string& data) {
    fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary) << data;
}

void test_inf() {
    // SHA-256 known-answer (FIPS example: "abc").
    assert(sha256_hex(std::string("abc")) ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    std::vector<std::string> errors;
    auto inf = InfFile::parse_text(kSampleInf, errors);
    assert(inf && errors.empty());
    auto info = describe_package(*inf);
    assert(info.provider == "Synthetic Devices Ltd");   // %String% expanded
    assert(info.driver_version == "2.4.1.0");
    assert(info.class_name == "USBDevice");
    assert(info.models.size() == 1);
    assert(info.models[0].description == "Synthetic Licence Dongle");
    assert(info.models[0].hardware_ids.size() == 2);
    assert(info.is_kmdf);
    assert(info.copy_files.size() == 1 && info.copy_files[0] == "synthdongle.sys");
    assert(info.services.size() == 1);
    assert(info.services[0].name == "SynthDongle");
    assert(info.services[0].binary == "synthdongle.sys");
    auto parsed = parse_usb_hardware_id(info.models[0].hardware_ids[1]);
    assert(parsed && parsed->first == 0x0529 && parsed->second == 0x0002);
    assert(!parse_usb_hardware_id("PCI\\VEN_8086&DEV_1234").has_value());

    // UTF-16LE INF (what most vendors actually ship).
    std::vector<uint8_t> utf16 = {0xff, 0xfe};
    for (char c : std::string(kSampleInf)) { utf16.push_back(uint8_t(c)); utf16.push_back(0); }
    errors.clear();
    auto inf16 = InfFile::parse_bytes(utf16, errors);
    assert(inf16 && describe_package(*inf16).provider == "Synthetic Devices Ltd");

    // Driver store: install, match, already-installed, conflict, tamper.
    fs::path base = fs::temp_directory_path() / "longene-test-store";
    fs::remove_all(base);
    fs::path pkg = base / "pkg";
    write_file(pkg / "synthdongle.inf", kSampleInf);
    write_file(pkg / "synthdongle.sys", "fake-sys-bytes-v1");
    write_file(pkg / "synthdongle.cat", "fake-catalog");

    DriverStore store(base / "store");
    auto first = store.install(pkg);
    assert(first.ok && !first.already_installed && first.driver);
    assert(store.list().size() == 1);
    assert(store.find_for_usb(0x0529, 0x0001).size() == 1);
    assert(store.find_for_usb(0x0529, 0x9999).empty());

    auto again = store.install(pkg);
    assert(again.ok && again.already_installed);
    assert(store.list().size() == 1);

    // Same provider+version, different bytes: refused without --force.
    write_file(pkg / "synthdongle.sys", "tampered-sys-bytes");
    auto conflict = store.install(pkg);
    assert(!conflict.ok);
    auto forced = store.install(pkg, /*force=*/true);
    assert(forced.ok);
    assert(store.list().size() == 2);

    // Verify detects a modified stored file.
    std::string problem;
    assert(store.verify(*first.driver, problem));
    write_file(first.driver->path / "synthdongle.sys", "evil");
    assert(!store.verify(*first.driver, problem));
    assert(problem.find("synthdongle.sys") != std::string::npos);

    // Beginner-safe failures, not crashes.
    assert(!store.install(base / "does-not-exist").ok);
    fs::path empty = base / "empty";
    fs::create_directories(empty);
    assert(!store.install(empty).ok);

    fs::remove_all(base);
    std::cout << "inf/store: ok\n";
}
