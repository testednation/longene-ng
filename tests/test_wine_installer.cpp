#include "longene/wine_installer.hpp"

#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sys/stat.h>

using namespace longene;
namespace fs = std::filesystem;

static void make_exec(const fs::path& p) {
    fs::create_directories(p.parent_path());
    { std::ofstream(p) << "#!/bin/sh\nexit 0\n"; }
    ::chmod(p.c_str(), 0755);
}

void test_wine_installer() {
    auto base = fs::temp_directory_path() / "longene-test-wine-installer";
    fs::remove_all(base);
    auto fake_bin = base / "bin";
    auto portable = base / "portable-wine";
    fs::create_directories(fake_bin);

    // 1. No wine, apt-get + pkexec present -> detects apt system install plan.
    make_exec(fake_bin / "apt-get");
    make_exec(fake_bin / "pkexec");
    auto plan = detect_wine_install_plan(portable, fake_bin.c_str());
    assert(!plan.wine_installed);
    assert(plan.distro_manager == "apt");
    assert(plan.system_cmd.size() >= 4 && plan.system_cmd[0] == "pkexec" &&
           plan.system_cmd[1] == "apt-get");
    assert(!plan.portable_url.empty());
    assert(plan.portable_url.find("11.23") != std::string::npos);

    // 2. Fedora dnf without pkexec -> falls back to sudo.
    auto fake_dnf = base / "bin-dnf";
    make_exec(fake_dnf / "dnf");
    make_exec(fake_dnf / "sudo");
    auto dnf_plan = detect_wine_install_plan(portable, fake_dnf.c_str());
    assert(!dnf_plan.wine_installed);
    assert(dnf_plan.distro_manager == "dnf");
    assert(dnf_plan.system_cmd[0] == "sudo" && dnf_plan.system_cmd[1] == "dnf");

    // 3. No package manager at all -> portable-only plan.
    auto empty_bin = base / "bin-empty";
    fs::create_directories(empty_bin);
    auto port_plan = detect_wine_install_plan(portable, empty_bin.c_str());
    assert(!port_plan.wine_installed);
    assert(port_plan.distro_manager.empty());
    assert(port_plan.system_cmd.empty());

    // 4. Portable Wine binary in portable_dir/bin/wine is detected automatically.
    make_exec(portable / "bin" / "wine");
    std::string found = find_wine_binary(portable, empty_bin.c_str());
    assert(found == (portable / "bin" / "wine").string());
    auto ready_plan = detect_wine_install_plan(portable, empty_bin.c_str());
    assert(ready_plan.wine_installed && ready_plan.wine_path == found);

    fs::remove_all(base);
    std::cout << "wine-installer: ok\n";
}
