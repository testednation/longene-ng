#include "longene/bottles.hpp"
#include "longene/msix.hpp"
#include "longene/service_shim.hpp"
#include "longene/vm.hpp"
#include "longene/webview2.hpp"

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace longene;

// Build a minimal stored (method 0) ZIP archive in memory so we can test the
// real MSIX/AppX unpacker without external zip tools.
static uint32_t test_crc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b)
            crc = (crc & 1) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
    return ~crc;
}

static void push_u16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x & 0xFF));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
}
static void push_u32(std::vector<uint8_t>& v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>((x >> (i * 8)) & 0xFF));
}

static std::vector<uint8_t> make_stored_zip(
    const std::vector<std::pair<std::string, std::string>>& files) {
    std::vector<uint8_t> out;
    struct Rec { std::string name; uint32_t crc; uint32_t sz; uint32_t off; };
    std::vector<Rec> recs;

    for (const auto& [name, content] : files) {
        uint32_t off = static_cast<uint32_t>(out.size());
        uint32_t sz = static_cast<uint32_t>(content.size());
        uint32_t crc = test_crc32(reinterpret_cast<const uint8_t*>(content.data()), sz);
        recs.push_back({name, crc, sz, off});

        push_u32(out, 0x04034b50u);  // local file header
        push_u16(out, 20);
        push_u16(out, 0);
        push_u16(out, 0);  // stored
        push_u16(out, 0);
        push_u16(out, 0);
        push_u32(out, crc);
        push_u32(out, sz);
        push_u32(out, sz);
        push_u16(out, static_cast<uint16_t>(name.size()));
        push_u16(out, 0);
        out.insert(out.end(), name.begin(), name.end());
        out.insert(out.end(), content.begin(), content.end());
    }
    uint32_t cd_off = static_cast<uint32_t>(out.size());
    for (const auto& r : recs) {
        push_u32(out, 0x02014b50u);  // central directory header
        push_u16(out, 20);
        push_u16(out, 20);
        push_u16(out, 0);
        push_u16(out, 0);
        push_u16(out, 0);
        push_u16(out, 0);
        push_u32(out, r.crc);
        push_u32(out, r.sz);
        push_u32(out, r.sz);
        push_u16(out, static_cast<uint16_t>(r.name.size()));
        push_u16(out, 0);
        push_u16(out, 0);
        push_u16(out, 0);
        push_u16(out, 0);
        push_u32(out, 0);
        push_u32(out, r.off);
        out.insert(out.end(), r.name.begin(), r.name.end());
    }
    uint32_t cd_sz = static_cast<uint32_t>(out.size()) - cd_off;
    push_u32(out, 0x06054b50u);  // EOCD
    push_u16(out, 0);
    push_u16(out, 0);
    push_u16(out, static_cast<uint16_t>(recs.size()));
    push_u16(out, static_cast<uint16_t>(recs.size()));
    push_u32(out, cd_sz);
    push_u32(out, cd_off);
    push_u16(out, 0);
    return out;
}

void test_v42_crossover_gaps() {
    fs::path tmp = fs::temp_directory_path() /
                   ("plugwine-v42-test-" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp, ec);

    // 1. Curated App Bottles & Recipes
    {
        auto recipes = builtin_app_recipes();
        assert(recipes.size() >= 6);
        assert(find_app_recipe("finance-quicken").has_value());
        assert(find_app_recipe("cad-solidworks").has_value());
        assert(find_app_recipe("creative-affinity").has_value());
        assert(find_app_recipe("audio-daw").has_value());

        BottleManager mgr(tmp / "bottles");
        auto b = mgr.create("My Quicken", "finance-quicken");
        assert(b.id == "my-quicken");
        assert(b.arch == "win64" && b.windows_version == "win10");
        assert(b.webview2_fix);
        assert(fs::exists(b.prefix_path / "plugwine-winver.reg"));
        assert(fs::exists(b.prefix_path / "plugwine-webview2.reg"));

        auto found = mgr.find("my-quicken");
        assert(found.has_value() && found->name == "My Quicken");

        auto dry_vc = mgr.install_component("my-quicken", "vcrun2022", true);
        assert(dry_vc.ok && dry_vc.dry_run &&
               dry_vc.message.find("winetricks -q vcrun2022") != std::string::npos);

        auto dry_asio = mgr.install_component("my-quicken", "wineasio", true);
        assert(dry_asio.ok && dry_asio.dry_run);

        assert(mgr.remove("my-quicken", true));
        assert(!mgr.find("my-quicken").has_value());
        assert(!fs::exists(b.prefix_path));
    }

    // 2. WebView2 Fixed-Version & Wine Compatibility Helper
    {
        fs::path pfx = tmp / "wv2-prefix";
        fs::path fake_rt = pfx / "drive_c" / "Program Files" / "PlugWine" / "WebView2Fixed" / "130.0";
        fs::create_directories(fake_rt, ec);
        {
            std::ofstream f(fake_rt / "msedgewebview2.exe", std::ios::binary);
            f << "MZ";
        }
        auto dry = configure_webview2_for_prefix(pfx, {}, true);
        assert(dry.ok && dry.dry_run);
        assert(dry.message.find("BrowserExecutableFolder") != std::string::npos);

        auto env = webview2_launch_env(pfx);
        assert(env.count("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS") == 1);
        assert(env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"].find("--no-sandbox") != std::string::npos);
        assert(env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"].find("--disable-gpu-compositing") != std::string::npos);
        assert(env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"].find("--in-process-gpu") == std::string::npos);
        assert(env.count("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER") == 1);
        assert(env["WEBVIEW2_BROWSER_EXECUTABLE_FOLDER"].find("WebView2Fixed") != std::string::npos);

        auto st = inspect_webview2_status(pfx);
        assert(st.fixed_runtime_present);
    }

    // 3. Safe MSIX / AppX Unpacker & AppxManifest.xml Parser
    {
        const std::string manifest_xml = R"(<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">
  <Identity Name="Acme.VectorStudio" Publisher="CN=Acme" Version="2.5.1.0" ProcessorArchitecture="x64" />
  <Properties>
    <DisplayName>Vector Studio V2</DisplayName>
    <PublisherDisplayName>Acme Creative</PublisherDisplayName>
  </Properties>
  <Applications>
    <Application Id="VectorApp" Executable="App\VectorStudio.exe">
      <uap:VisualElements DisplayName="Vector Studio V2" />
    </Application>
  </Applications>
</Package>)";

        auto msix_bytes = make_stored_zip({
            {"AppxManifest.xml", manifest_xml},
            {"App/VectorStudio.exe", "MZ-FAKE-PE-PAYLOAD"},
        });

        auto info = inspect_msix_bytes(msix_bytes, "VectorStudio.msix");
        assert(info.ok);
        assert(info.identity_name == "Acme.VectorStudio");
        assert(info.version == "2.5.1.0");
        assert(info.display_name == "Vector Studio V2");
        assert(info.applications.size() == 1);
        assert(info.applications[0].executable == "App/VectorStudio.exe");

        fs::path unpack_dir = tmp / "msix-unpacked";
        auto res = unpack_msix_bytes(msix_bytes, "VectorStudio.msix", unpack_dir, false);
        assert(res.ok);
        assert(res.exe_paths.size() == 1);
        assert(res.exe_paths[0].filename() == "VectorStudio.exe");
        assert(fs::exists(res.exe_paths[0]));

        // 3b. v4.4.0: ZIP64 MSIX/ADIX + URL-decoded VFS + uap10:Parameters + Registry.dat regf hive
        auto build_zip64 = [](const std::vector<std::pair<std::string, std::string>>& files) {
            std::vector<uint8_t> z;
            auto p16 = [&](uint16_t v) { z.push_back(v & 0xff); z.push_back((v >> 8) & 0xff); };
            auto p32 = [&](uint32_t v) { for (int i = 0; i < 4; ++i) z.push_back((v >> (8 * i)) & 0xff); };
            auto p64 = [&](uint64_t v) { for (int i = 0; i < 8; ++i) z.push_back((v >> (8 * i)) & 0xff); };
            auto crc32 = [](const std::string& s) {
                uint32_t c = 0xffffffffu;
                for (unsigned char ch : s) {
                    c ^= ch;
                    for (int k = 0; k < 8; ++k) c = (c >> 1) ^ (0xedb88320u & (0u - (c & 1u)));
                }
                return ~c;
            };
            struct Rec { std::string name; uint32_t crc; uint64_t sz; uint64_t off; };
            std::vector<Rec> recs;
            for (const auto& [name, body] : files) {
                uint64_t off = z.size();
                uint32_t crc = crc32(body);
                z.insert(z.end(), {'P', 'K', 3, 4});
                p16(45); p16(0); p16(0); p16(0); p16(0);
                p32(crc); p32(static_cast<uint32_t>(body.size())); p32(static_cast<uint32_t>(body.size()));
                p16(static_cast<uint16_t>(name.size())); p16(0);
                z.insert(z.end(), name.begin(), name.end());
                z.insert(z.end(), body.begin(), body.end());
                recs.push_back({name, crc, body.size(), off});
            }
            uint64_t cd_off = z.size();
            for (const auto& r : recs) {
                z.insert(z.end(), {'P', 'K', 1, 2});
                p16(45); p16(45); p16(0); p16(0); p16(0); p16(0);
                p32(r.crc); p32(0xffffffffu); p32(0xffffffffu);
                p16(static_cast<uint16_t>(r.name.size()));
                p16(28);  // ZIP64 extra field: 4 hdr + 3*8
                p16(0); p16(0); p16(0); p32(0);
                p32(0xffffffffu);
                z.insert(z.end(), r.name.begin(), r.name.end());
                p16(0x0001); p16(24);
                p64(r.sz); p64(r.sz); p64(r.off);
            }
            uint64_t cd_sz = z.size() - cd_off;
            uint64_t z64_off = z.size();
            // ZIP64 End of Central Directory Record (56 bytes)
            z.insert(z.end(), {'P', 'K', 6, 6});
            p64(44); p16(45); p16(45); p32(0); p32(0);
            p64(recs.size()); p64(recs.size()); p64(cd_sz); p64(cd_off);
            // ZIP64 End of Central Directory Locator (20 bytes)
            z.insert(z.end(), {'P', 'K', 6, 7});
            p32(0); p64(z64_off); p32(1);
            // Standard EOCD with ZIP64 sentinels (22 bytes)
            z.insert(z.end(), {'P', 'K', 5, 6});
            p16(0); p16(0); p16(0xffffu); p16(0xffffu);
            p32(0xffffffffu); p32(0xffffffffu); p16(0);
            return z;
        };

        // Build a minimal valid Windows regf binary hive: REGISTRY -> MACHINE -> Software\CAD (InstallDir, Flags)
        auto build_regf_hive = []() -> std::string {
            std::vector<uint8_t> h(0x2000, 0);
            auto w16 = [&](size_t o, uint16_t v) { h[o] = v & 0xff; h[o + 1] = (v >> 8) & 0xff; };
            auto w32 = [&](size_t o, uint32_t v) { for (int i = 0; i < 4; ++i) h[o + i] = (v >> (8 * i)) & 0xff; };
            std::memcpy(&h[0], "regf", 4);
            w32(0x24, 0x20);  // root nk cell offset inside hbin
            std::memcpy(&h[0x1000], "hbin", 4);
            w32(0x1008, 0x1000);
            auto cell = [&](uint32_t rel, uint32_t sz) { w32(0x1000 + rel, static_cast<uint32_t>(-static_cast<int32_t>(sz))); };
            auto write_nk = [&](uint32_t rel, const std::string& name, uint32_t nsub, uint32_t sub_off, uint32_t nval, uint32_t val_off) {
                uint32_t sz = (4 + 76 + static_cast<uint32_t>(name.size()) + 7) & ~7u;
                cell(rel, sz);
                size_t p = 0x1000 + rel + 4;
                h[p] = 'n'; h[p + 1] = 'k';
                w16(p + 2, 0x0020);  // ASCII name
                w32(p + 20, nsub);
                w32(p + 28, sub_off);
                w32(p + 36, nval);
                w32(p + 40, val_off);
                w16(p + 72, static_cast<uint16_t>(name.size()));
                std::memcpy(&h[p + 76], name.data(), name.size());
            };
            // Layout inside hbin:
            // 0x020: nk "REGISTRY" -> lh @ 0x090 -> nk "MACHINE" @ 0x0B0 -> lh @ 0x120 -> nk "Software" @ 0x140
            // 0x140: nk "Software" -> val_list @ 0x1C0 -> vk1 @ 0x1E0 (REG_SZ @ 0x220), vk2 @ 0x2A0 (REG_DWORD inline)
            write_nk(0x020, "REGISTRY", 1, 0x090, 0, 0xffffffffu);
            cell(0x090, 16); h[0x1094] = 'l'; h[0x1095] = 'h'; w16(0x1096, 1); w32(0x1098, 0x0B0);
            write_nk(0x0B0, "MACHINE", 1, 0x120, 0, 0xffffffffu);
            cell(0x120, 16); h[0x1124] = 'l'; h[0x1125] = 'h'; w16(0x1126, 1); w32(0x1128, 0x140);
            write_nk(0x140, "Software", 0, 0xffffffffu, 2, 0x1C0);
            cell(0x1C0, 16); w32(0x11C4, 0x1E0); w32(0x11C8, 0x2A0);
            // vk1: "Location" = REG_SZ "[{ProgramFilesX64}]\\Cad 2027"
            std::string val_str = "[{ProgramFilesX64}]\\Cad 2027";
            std::vector<uint8_t> u16;
            for (char c : val_str) { u16.push_back(static_cast<uint8_t>(c)); u16.push_back(0); }
            u16.push_back(0); u16.push_back(0);
            cell(0x220, 128); std::memcpy(&h[0x1224], u16.data(), u16.size());
            cell(0x1E0, 40);
            h[0x11E4] = 'v'; h[0x11E5] = 'k';
            w16(0x11E6, 8); w32(0x11E8, static_cast<uint32_t>(u16.size()));
            w32(0x11EC, 0x220); w32(0x11F0, 1); w16(0x11F4, 1);
            std::memcpy(&h[0x11F8], "Location", 8);
            // vk2: "Build" = REG_DWORD 0x2027 (inline)
            cell(0x2A0, 32);
            h[0x12A4] = 'v'; h[0x12A5] = 'k';
            w16(0x12A6, 5); w32(0x12A8, 0x80000004u);
            w32(0x12AC, 0x2027u); w32(0x12B0, 4); w16(0x12B4, 1);
            std::memcpy(&h[0x12B8], "Build", 5);
            return std::string(reinterpret_cast<const char*>(h.data()), h.size());
        };

        const std::string adix_manifest = R"(<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap10="http://schemas.microsoft.com/appx/manifest/uap/windows10/10">
  <Identity Name="CadVendor.TrueView.2027" Publisher="CN=CadVendor" Version="26.0.60.0" ProcessorArchitecture="x64" />
  <Properties><DisplayName>CAD Viewer 2027</DisplayName></Properties>
  <Applications>
    <Application Id="CAD" Executable="VFS\ProgramFilesX64\Cad 2027\cad.exe" uap10:Parameters="/language &quot;en-US&quot;">
    </Application>
  </Applications>
</Package>)";

        auto z64_bytes = build_zip64({
            {"AppxManifest.xml", adix_manifest},
            {"Registry.dat", build_regf_hive()},
            {"VFS/ProgramFilesX64/Cad%202027/cad.exe", "MZ-ZIP64-VFS-EXE"},
        });

        auto z64_info = inspect_msix_bytes(z64_bytes, "cad2027.adix");
        assert(z64_info.ok);
        assert(z64_info.has_vfs);
        assert(z64_info.has_registry_dat);
        assert(z64_info.applications.size() == 1);
        assert(z64_info.applications[0].parameters == "/language \"en-US\"");

        fs::path z64_dir = tmp / "adix-unpacked";
        auto z64_res = unpack_msix_bytes(z64_bytes, "cad2027.adix", z64_dir, false);
        assert(z64_res.ok);
        assert(z64_res.exe_paths.size() == 1);
        assert(z64_res.exe_paths[0].filename() == "cad.exe");
        assert(fs::exists(z64_dir / "VFS" / "ProgramFilesX64" / "Cad 2027" / "cad.exe"));
        assert(z64_res.registry_values_exported == 2);
        assert(fs::exists(z64_res.registry_reg_file));
        {
            std::ifstream rf(z64_res.registry_reg_file);
            std::string reg_txt((std::istreambuf_iterator<char>(rf)), {});
            assert(reg_txt.find("[HKEY_LOCAL_MACHINE\\Software]") != std::string::npos);
            assert(reg_txt.find("\"Location\"=\"Z:") != std::string::npos);
            assert(reg_txt.find("ProgramFilesX64") != std::string::npos);
            assert(reg_txt.find("\"Build\"=dword:00002027") != std::string::npos);
        }

        // 3c. v4.4.0: Per-app AppDefaults\msedgewebview2.exe dcomp override
        fs::path dcomp_pfx = tmp / "wv2-appdefault-pfx";
        auto wv_res = configure_webview2_for_prefix(dcomp_pfx, {}, false);
        assert(wv_res.ok);
        {
            std::ifstream rf(wv_res.reg_file);
            std::string rtxt((std::istreambuf_iterator<char>(rf)), {});
            assert(rtxt.find("[HKEY_CURRENT_USER\\Software\\Wine\\AppDefaults\\msedgewebview2.exe\\DllOverrides]") != std::string::npos);
            assert(rtxt.find("\"dcomp\"=-") != std::string::npos);
        }
    }

    // 4. Turnkey Tier 4 Micro-VM Quickstart & Seamless RemoteApp
    {
        auto host = inspect_vm_host_readiness();
        assert(!host.summary.empty());

        VmQuickstartConfig cfg;
        cfg.disk = tmp / "win11.qcow2";
        cfg.rdp_port = 13389;
        cfg.usb_vid = 0x0529;
        cfg.usb_pid = 0x0001;
        cfg.headless = true;

        auto cmd = build_vm_quickstart_command(cfg, host);
        assert(!cmd.empty() && cmd[0] == "qemu-system-x86_64");
        auto joined = [&]() {
            std::string s;
            for (const auto& a : cmd) s += a + " ";
            return s;
        }();
        assert(joined.find("hostfwd=tcp:127.0.0.1:13389-:3389") != std::string::npos);
        assert(joined.find("vendorid=0x0529,productid=0x0001") != std::string::npos);
        assert(joined.find("-display none") != std::string::npos);

        auto qres = run_vm_quickstart(cfg, true);
        assert(qres.ok && qres.dry_run);

        auto lres = launch_remoteapp(R"(C:\Program Files\App\Tool.exe)",
                                     "127.0.0.1", 13389, "PlugWine", true);
        assert(lres.ok && lres.dry_run);
        assert(lres.message.find("127.0.0.1:13389") != std::string::npos);
    }

    // 5. Audio Bridge + Expanded Service Profiles (iLok / eLicenser / FlexNet)
    {
        auto aud = inspect_audio_bridge_status();
        assert(!aud.summary.empty());
        auto profs = known_service_profiles();
        bool has_ilok = false, has_flex = false;
        for (const auto& p : profs) {
            if (p.service == "PACELicenseDServices") has_ilok = true;
            if (p.service == "lmgrd" && p.tcp_port == 27000) has_flex = true;
        }
        assert(has_ilok && has_flex);
        auto creative = find_app_recipe("creative-affinity");
        assert(creative.has_value());
        assert(creative->name.find("Xara") != std::string::npos);
        assert(std::find(creative->components.begin(), creative->components.end(),
                         "webview2-fixed") != creative->components.end());
    }

    fs::remove_all(tmp, ec);
    std::cout << "v42_crossover_gaps: ok\n";
}
