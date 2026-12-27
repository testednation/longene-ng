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
