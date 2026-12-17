#include "longene/tiers.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
using namespace longene;
namespace fs = std::filesystem;

void test_tiers() {
    auto base = fs::temp_directory_path() / "longene-test-tiers";
    fs::remove_all(base);
    fs::create_directories(base / "sys/kernel/iommu_groups");
    fs::create_directories(base / "dev/vfio");
    { std::ofstream(base / "dev/vfio/vfio"); }
    { std::ofstream(base / "dev/kvm"); }

    auto tier3 = check_tier3_readiness(base / "sys", base / "dev");
    assert(tier3.ready && !tier3.summary.empty());
    auto tier4 = check_tier4_readiness(base / "dev", true);
    assert(tier4.ready);
    assert(!check_tier4_readiness(base / "dev", false).ready);
    assert(!check_tier3_readiness(base / "nope", base / "nope").ready);

    auto cmd = micro_vm_command("windows.qcow2", 0x0529, 0x0001);
    bool has_usb = false, has_kvm = false;
    for (const auto& arg : cmd) {
        if (arg.find("vendorid=0x0529") != std::string::npos) has_usb = true;
        if (arg.find("accel=kvm") != std::string::npos) has_kvm = true;
    }
    assert(has_usb && has_kvm);
    fs::remove_all(base);
    std::cout << "tiers: ok\n";
}
