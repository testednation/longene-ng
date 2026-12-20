// Installer payload extraction tests (2.6.0): synthetic ZIPs built
// byte by byte -- stored, deflate (raw stored DEFLATE block, so the
// test needs no compressor), embedded-in-PE, traversal, overwrite
// refusal, unsupported-format guidance.
#include "longene/installer.hpp"
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
using namespace longene;
namespace fs = std::filesystem;

namespace {

uint32_t crc32(const std::string& s) {
    uint32_t crc = 0xffffffffu;
    for (unsigned char c : s) {
        crc ^= c;
        for (int k = 0; k < 8; ++k)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return ~crc;
}

void put16(std::vector<uint8_t>& b, uint16_t v) {
    b.push_back(v & 0xff); b.push_back(v >> 8);
}
void put32(std::vector<uint8_t>& b, uint32_t v) {
    put16(b, v & 0xffff); put16(b, v >> 16);
}

struct Entry {
    std::string name;
    std::string data;
    bool deflate = false;
};

// A valid raw-DEFLATE stream holding one stored block.
std::string deflate_stored(const std::string& s) {
    std::string out;
    out += '\x01';  // final block, stored
    uint16_t len = static_cast<uint16_t>(s.size());
    out += static_cast<char>(len & 0xff);
    out += static_cast<char>(len >> 8);
    uint16_t nlen = static_cast<uint16_t>(~len);
    out += static_cast<char>(nlen & 0xff);
    out += static_cast<char>(nlen >> 8);
    out += s;
    return out;
}

std::vector<uint8_t> make_zip(const std::vector<Entry>& entries,
                              const std::string& prefix = "") {
    std::vector<uint8_t> b(prefix.begin(), prefix.end());
    struct Done { Entry e; std::string comp; uint32_t offset; };
    std::vector<Done> done;
    for (const auto& e : entries) {
        std::string comp = e.deflate ? deflate_stored(e.data) : e.data;
        uint32_t offset = static_cast<uint32_t>(b.size() - prefix.size());
        put32(b, 0x04034b50);
        put16(b, 20); put16(b, 0);
        put16(b, e.deflate ? 8 : 0);
        put16(b, 0); put16(b, 0);  // time/date
        put32(b, crc32(e.data));
        put32(b, static_cast<uint32_t>(comp.size()));
        put32(b, static_cast<uint32_t>(e.data.size()));
        put16(b, static_cast<uint16_t>(e.name.size()));
        put16(b, 0);
        b.insert(b.end(), e.name.begin(), e.name.end());
        b.insert(b.end(), comp.begin(), comp.end());
        done.push_back({e, comp, offset});
    }
    uint32_t cd_offset = static_cast<uint32_t>(b.size() - prefix.size());
    for (const auto& d : done) {
        put32(b, 0x02014b50);
        put16(b, 20); put16(b, 20); put16(b, 0);
        put16(b, d.e.deflate ? 8 : 0);
        put16(b, 0); put16(b, 0);
        put32(b, crc32(d.e.data));
        put32(b, static_cast<uint32_t>(d.comp.size()));
        put32(b, static_cast<uint32_t>(d.e.data.size()));
        put16(b, static_cast<uint16_t>(d.e.name.size()));
        put16(b, 0); put16(b, 0); put16(b, 0); put16(b, 0);
        put32(b, 0);  // external attrs
        put32(b, d.offset);
        b.insert(b.end(), d.e.name.begin(), d.e.name.end());
    }
    uint32_t cd_size = static_cast<uint32_t>(b.size() - prefix.size()) - cd_offset;
    put32(b, 0x06054b50);
    put16(b, 0); put16(b, 0);
    put16(b, static_cast<uint16_t>(done.size()));
    put16(b, static_cast<uint16_t>(done.size()));
    put32(b, cd_size);
    put32(b, cd_offset);
    put16(b, 0);
    return b;
}

std::string slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

}  // namespace

void test_extract() {
    fs::path base = fs::temp_directory_path() / "longene-test-extract";
    fs::remove_all(base);
    fs::create_directories(base);

    // Stored + deflate INF package in a plain ZIP.
    auto zip = make_zip({
        {"drivers/dongle.inf", "[Version]\nClass=USB\n", false},
        {"drivers/dongle.sys", std::string(300, 'S'), true},
        {"drivers/dongle.cat", "catalog", false},
        {"readme.txt", "hello", false},
    });
    auto r = extract_installer(zip, "drivers.zip", (base / "out1").string());
    assert(r.ok && r.supported);
    assert(r.extracted_files.size() == 4);
    assert(slurp(base / "out1/drivers/dongle.sys") == std::string(300, 'S'));
    assert(r.driver_package_dirs.size() == 1);
    assert(r.next_command ==
           "longenectl install " + (base / "out1/drivers").string());

    // Overwrite refusal, then --force.
    auto again = extract_installer(zip, "drivers.zip", (base / "out1").string());
    assert(!again.ok);
    assert(again.explanation.find("overwrite") != std::string::npos);
    ExtractOptions force; force.force = true;
    assert(extract_installer(zip, "drivers.zip", (base / "out1").string(), force).ok);

    // ZIP payload embedded in a PE stub (self-extracting style).
    std::string stub = "MZ" + std::string(200, '\0') + "setup stub";
    auto sfx = make_zip({{"usbkey.inf", "[Version]\n", false},
                         {"usbkey64.sys", "driver", true}}, stub);
    auto r2 = extract_installer(sfx, "Install.exe", (base / "out2").string());
    assert(r2.ok);
    assert(r2.kind.find("self-extracting") != std::string::npos);
    assert(slurp(base / "out2/usbkey64.sys") == "driver");
    assert(r2.next_command ==
           "longenectl install " + (base / "out2").string());

    // Traversal and absolute paths: whole archive refused, no writes.
    auto evil = make_zip({{"good.inf", "x", false},
                          {"../evil.inf", "x", false}});
    auto r3 = extract_installer(evil, "evil.zip", (base / "out3").string());
    assert(!r3.ok);
    assert(!fs::exists(base / "evil.inf"));
    assert(!fs::exists(base / "out3/good.inf"));
    auto abs = make_zip({{"/etc/evil.inf", "x", false}});
    assert(!extract_installer(abs, "abs.zip", (base / "out4").string()).ok);
    auto win = make_zip({{"..\\evil.inf", "x", false}});
    assert(!extract_installer(win, "win.zip", (base / "out5").string()).ok);

    // Caps: entry-count limit refuses before writing.
    ExtractOptions tiny; tiny.max_entries = 1;
    auto r4 = extract_installer(zip, "drivers.zip", (base / "out6").string(), tiny);
    assert(!r4.ok && !fs::exists(base / "out6"));

    // Unsupported formats: honest guidance, nothing extracted/run.
    std::vector<uint8_t> msi = {0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1};
    auto r5 = extract_installer(msi, "GrdDriversEN.msi", (base / "out7").string());
    assert(!r5.ok && !r5.supported && r5.kind == "MSI package");
    assert(r5.explanation.find("msiexec /a") != std::string::npos);
    assert(!fs::exists(base / "out7"));

    std::string burn = "MZ....WixBurn....WiX Toolset....";
    auto r6 = extract_installer({burn.begin(), burn.end()}, "GrdDrivers.exe",
                                (base / "out8").string());
    assert(!r6.ok && !r6.supported && r6.kind == "WiX Burn installer");
    assert(r6.explanation.find("could not unpack") != std::string::npos);

    std::string nsis = "MZ....Nullsoft Install System....";
    auto r7 = extract_installer({nsis.begin(), nsis.end()}, "setup.exe",
                                (base / "out9").string());
    assert(!r7.ok && r7.kind == "NSIS installer");

    // Nested installer inside a ZIP: point at the next extraction.
    auto outer = make_zip({{"Install.exe", "MZ payload", false}});
    auto r8 = extract_installer(outer, "install.zip", (base / "out10").string());
    assert(r8.ok && r8.driver_package_dirs.empty());
    assert(r8.next_command.find("extract-installer") != std::string::npos);
    assert(r8.next_command.find("Install.exe") != std::string::npos);


    // Burn-like: stored CAB appended after an MZ stub.
    {
        auto put16 = [](std::vector<uint8_t>& b, uint16_t v) {
            b.push_back(v & 0xff); b.push_back(v >> 8);
        };
        auto put32 = [](std::vector<uint8_t>& b, uint32_t v) {
            for (int i = 0; i < 4; ++i) b.push_back((v >> (8 * i)) & 0xff);
        };
        std::string inf = "[Version]\n";
        std::string sys = "MZsys";
        std::string stream = inf + sys;
        std::vector<uint8_t> cab = {'M', 'S', 'C', 'F'};
        put32(cab, 0); put32(cab, 0); put32(cab, 0);
        size_t coff_files_pos = cab.size(); put32(cab, 0);
        put32(cab, 0);
        cab.push_back(3); cab.push_back(1);  // version 1.3
        put16(cab, 1);  // folders
        put16(cab, 2);  // files
        put16(cab, 0);  // flags
        put16(cab, 0); put16(cab, 0);
        // folder entry (data offset patched below)
        size_t folder_pos = cab.size();
        put32(cab, 0); put16(cab, 1); put16(cab, 0);  // stored
        uint32_t coff_files = static_cast<uint32_t>(cab.size());
        cab[coff_files_pos] = coff_files & 0xff;
        cab[coff_files_pos + 1] = (coff_files >> 8) & 0xff;
        auto file_entry = [&](uint32_t size, uint32_t start,
                              const std::string& name) {
            put32(cab, size); put32(cab, start);
            put16(cab, 0); put16(cab, 0); put16(cab, 0); put16(cab, 0);
            cab.insert(cab.end(), name.begin(), name.end());
            cab.push_back(0);
        };
        file_entry(inf.size(), 0, "dongle.inf");
        file_entry(sys.size(), inf.size(), "dongle.sys");
        uint32_t data_off = static_cast<uint32_t>(cab.size());
        cab[folder_pos] = data_off & 0xff;
        cab[folder_pos + 1] = (data_off >> 8) & 0xff;
        put32(cab, 0);  // checksum
        put16(cab, stream.size());
        put16(cab, stream.size());
        cab.insert(cab.end(), stream.begin(), stream.end());
        std::vector<uint8_t> burn = {'M', 'Z'};
        burn.insert(burn.end(), cab.begin(), cab.end());
        auto rc = extract_installer(burn, "bundle.exe",
                                    (base / "outcab").string());
        assert(rc.ok && rc.extracted_files.size() == 2);
        assert(rc.driver_package_dirs.size() == 1);
        assert(rc.next_command.find("longenectl install") !=
               std::string::npos);
        assert(slurp(base / "outcab" / "dongle.inf") == inf);
    }
    // Real MSI (3.1.0): LONGENE_TEST_MSI points at a vendor MSI whose
    // cabinet holds hashed fil<hash> names; the File/Component/
    // Directory tables must restore real names and folders, so the
    // INF package folder is directly installable. Verified with the
    // Guardant x64 MSI (grdkey.inf/.sys/.cat under Guardant/Drivers).
    if (const char* msi_path = std::getenv("LONGENE_TEST_MSI")) {
        std::ifstream in(msi_path, std::ios::binary);
        std::vector<uint8_t> msi((std::istreambuf_iterator<char>(in)),
                                 std::istreambuf_iterator<char>());
        assert(!msi.empty());
        auto rm = extract_installer(msi, "vendor.msi",
                                    (base / "outmsi").string());
        assert(rm.ok);
        assert(rm.kind.find("names restored") != std::string::npos);
        bool saw_inf = false;
        for (const auto& name : rm.extracted_files) {
            assert(name.find("fil") != 0);  // no hashed names left
            if (name.size() > 4 &&
                name.substr(name.size() - 4) == ".inf")
                saw_inf = true;
        }
        assert(saw_inf);
        assert(!rm.driver_package_dirs.empty());
        assert(rm.next_command.find("longenectl install") !=
               std::string::npos);
        std::cout << "extract: real MSI names restored ("
                  << rm.extracted_files.size() << " files, driver folder "
                  << rm.driver_package_dirs[0] << ")\n";
    }

    // Synthetic NSIS: firstheader + stored header + payload blocks.
    {
        std::vector<uint8_t> nsis = {'M', 'Z'};
        nsis.resize(64, 0);
        auto put32 = [&](uint32_t v) {
            for (int i = 0; i < 4; ++i) nsis.push_back(v >> (8 * i));
        };
        put32(0);            // flags
        put32(0xdeadbeefu);  // signature
        const char* magic = "NullsoftInst";
        nsis.insert(nsis.end(), magic, magic + 12);
        put32(16);  // header length
        put32(0);   // all following data
        put32(16);  // stored header block
        nsis.insert(nsis.end(), 16, 0);
        std::string inf = "[Version]\nSignature=\"$WINDOWS NT$\"\n"
                          "[Manufacturer]\n%M%=Models\n";
        put32(static_cast<uint32_t>(inf.size()));
        nsis.insert(nsis.end(), inf.begin(), inf.end());
        std::vector<uint8_t> sys = {'M', 'Z', 1, 2, 3, 4};
        put32(static_cast<uint32_t>(sys.size()));
        nsis.insert(nsis.end(), sys.begin(), sys.end());
        auto rn = extract_installer(nsis, "setup.exe",
                                    (base / "outnsis").string());
        assert(rn.ok);
        assert(rn.extracted_files.size() == 2);
        bool saw_inf = false;
        for (const auto& name : rn.extracted_files)
            if (name.ends_with(".inf")) saw_inf = true;
        assert(saw_inf);
        assert(!rn.driver_package_dirs.empty());
    }

    // Synthetic Inno: marker + zlib stored-block INF payload.
    {
        std::string inf = "[Version]\nSignature=\"$WINDOWS NT$\"\n"
                          "[Manufacturer]\n%M%=Models\n";
        std::vector<uint8_t> inno = {'M', 'Z'};
        std::string marker = "Inno Setup Setup Data";
        inno.insert(inno.end(), marker.begin(), marker.end());
        inno.push_back(0x78);
        inno.push_back(0x01);
        inno.push_back(0x01);  // stored, final block
        uint16_t len = static_cast<uint16_t>(inf.size());
        inno.push_back(len & 0xff);
        inno.push_back(len >> 8);
        uint16_t nlen = ~len;
        inno.push_back(nlen & 0xff);
        inno.push_back(nlen >> 8);
        inno.insert(inno.end(), inf.begin(), inf.end());
        uint32_t a = 1, b = 0;
        for (unsigned char c : inf) {
            a = (a + c) % 65521;
            b = (b + a) % 65521;
        }
        uint32_t adler = (b << 16) | a;
        for (int i = 3; i >= 0; --i) inno.push_back(adler >> (8 * i));
        auto ri = extract_installer(inno, "setup.exe",
                                    (base / "outinno").string());
        assert(ri.ok);
        bool saw_inf = false;
        for (const auto& name : ri.extracted_files)
            if (name.ends_with(".inf")) saw_inf = true;
        assert(saw_inf);
    }
    fs::remove_all(base);
    std::cout << "extract: ok\n";
}
