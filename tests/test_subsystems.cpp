#include "longene/gui.hpp"
#include "longene/subsystems.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace longene;

static std::string subsys_http(uint16_t port, const std::string& method,
                               const std::string& path) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    assert(::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a)) == 0);
    std::string req = method + " " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    ssize_t w = ::write(fd, req.data(), req.size());
    assert(w == static_cast<ssize_t>(req.size()));
    std::string resp;
    char buf[2048];
    for (;;) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n <= 0) break;
        resp.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return resp;
}

void test_subsystems() {
    fs::path tmp = fs::temp_directory_path() /
                   ("plugwine-subsys-test-" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(tmp, ec);
    fs::create_directories(tmp, ec);

    // 1. Default catalog has all 8 subsystem translators enabled.
    auto items = list_subsystems(tmp);
    assert(items.size() == 8);
    for (const auto& s : items) assert(s.enabled);
    assert(build_plugwine_subsys_env(tmp) == "all");

    // 2. Toggle individual subsystems and verify persistence + env formatting.
    assert(!set_subsystem_enabled("nonexistent-layer", false, tmp));
    assert(set_subsystem_enabled("winrt", false, tmp));
    assert(set_subsystem_enabled("wts", false, tmp));
    std::string env = build_plugwine_subsys_env(tmp);
    assert(env.find("winrt") == std::string::npos);
    assert(env.find("wts") == std::string::npos);
    assert(env.find("shell") != std::string::npos);
    assert(env.find("dwm") != std::string::npos);
    assert(env.find("gdi") != std::string::npos);
    assert(env.find("appmodel") != std::string::npos);
    assert(env.find("webview2") != std::string::npos);

    // 3. Disable all -> "none"; re-enable all -> "all".
    assert(set_subsystem_enabled("all", false, tmp));
    assert(build_plugwine_subsys_env(tmp) == "none");
    assert(set_subsystem_enabled("all", true, tmp));
    assert(build_plugwine_subsys_env(tmp) == "all");

    // 4. PE auditor on a compiled Wine PE binary (if present in build dir) + missing file.
    auto missing = audit_subsystems_for_pe(tmp / "nope.exe", tmp);
    assert(!missing.ok);

    fs::path synth_sys = fs::path(LONGENE_SOURCE_DIR) / "build" / "synthdongle.sys";
    if (fs::exists(synth_sys, ec)) {
        auto krep = audit_subsystems_for_pe(synth_sys, tmp);
        assert(krep.ok);
        assert(krep.needs_tier4_kvm);
    }
    fs::path wine_dll = fs::path(LONGENE_SOURCE_DIR) / "build" / "longene_wine.dll";
    if (fs::exists(wine_dll, ec)) {
        auto urep = audit_subsystems_for_pe(wine_dll, tmp);
        assert(urep.ok);
        assert(!urep.needs_tier4_kvm);
        assert(urep.arch == "x64 (PE32+)");
    }

    // 5. GUI /api/subsystems endpoint returns all layers cleanly.
    GuiServer srv;
    assert(srv.start(0).empty());
    std::string r = subsys_http(srv.port(), "GET", "/api/subsystems");
    assert(r.find("200 OK") != std::string::npos);
    assert(r.find("\"winrt\"") != std::string::npos);
    assert(r.find("\"shell\"") != std::string::npos);
    assert(r.find("\"appmodel\"") != std::string::npos);
    assert(r.find("\"wts\"") != std::string::npos);
    srv.stop();

    // 6. v4.4.0: .exe.config <probing privatePath="..."/> + SxS assembly dir auto-resolver.
    {
        fs::path odis_root = tmp / "autodesk-setup";
        fs::create_directories(odis_root / "ODIS" / "odis.bs.win", ec);
        fs::create_directories(odis_root / "ODIS" / "odis.bs.wx", ec);
        fs::create_directories(odis_root / "ODIS" / "empty-docs", ec);
        { std::ofstream f(odis_root / "Setup.exe"); f << "MZ"; }
        {
            std::ofstream f(odis_root / "Setup.exe.config");
            f << "<configuration><windows><assemblyBinding>"
              << "<probing privatePath=\"ODIS;../escape;/abs/path\"/>"
              << "</assemblyBinding></windows></configuration>\n";
        }
        { std::ofstream f(odis_root / "ODIS" / "odis.bs.win" / "odis.bs.win.manifest"); f << "<assembly/>"; }
        { std::ofstream f(odis_root / "ODIS" / "odis.bs.wx" / "wxmsw331u.dll"); f << "MZ"; }
        { std::ofstream f(odis_root / "ODIS" / "empty-docs" / "readme.txt"); f << "hi"; }

        auto dirs = resolve_exe_probing_paths(odis_root / "Setup.exe");
        assert(dirs.size() == 3);  // ODIS, ODIS/odis.bs.win, ODIS/odis.bs.wx (not empty-docs, not ../escape)
        std::string wp = build_winepath_for_exe(odis_root / "Setup.exe", {}, "C:\\custom");
        assert(wp.find("ODIS\\odis.bs.win") != std::string::npos);
        assert(wp.find("ODIS\\odis.bs.wx") != std::string::npos);
        assert(wp.find("C:\\custom") != std::string::npos);
        assert(wp.find("escape") == std::string::npos);
        assert(wp.find("empty-docs") == std::string::npos);
    }

    // 7. v4.5.0: Verify updated catalog entries and zero-extra-dep PE imports on Wine shim DLLs.
    {
        std::string all_apis;
        for (const auto& s : items) {
            for (const auto& a : s.translated_apis) all_apis += a + "\n";
        }
        assert(all_apis.find("DispatcherQueue") != std::string::npos);
        assert(all_apis.find("Windows.UI.Composition") != std::string::npos);
        assert(all_apis.find("UIAnimation") != std::string::npos);
        assert(all_apis.find("ID2D1ColorContext1") != std::string::npos);
        assert(all_apis.find("IDXGIDevice4") != std::string::npos);
        assert(all_apis.find("D3DReflect") != std::string::npos);

        for (const char* name : {"longene_wine.dll", "longene_wine32.dll"}) {
            fs::path p = fs::path(LONGENE_SOURCE_DIR) / "build" / name;
            if (!fs::exists(p, ec)) continue;
            auto rep = audit_subsystems_for_pe(p, tmp);
            assert(rep.ok);
            assert(!rep.needs_tier4_kvm);
        }
    }

    fs::remove_all(tmp, ec);
    std::cout << "test_subsystems: PASS\n";
}
