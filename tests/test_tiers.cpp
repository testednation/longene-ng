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

    // Tier 3 PCI/VFIO sysfs enumeration test.
    auto pci_root = base / "sys/bus/pci/devices";
    auto dev0 = pci_root / "0000:03:00.0";
    auto drv0 = base / "sys/bus/pci/drivers/vfio-pci";
    auto grp0 = base / "sys/kernel/iommu_groups/12";
    fs::create_directories(dev0);
    fs::create_directories(drv0);
    fs::create_directories(grp0);
    { std::ofstream(dev0 / "vendor") << "0x1093\n"; }
    { std::ofstream(dev0 / "device") << "0x70b8\n"; }
    { std::ofstream(dev0 / "class") << "0xff0000\n"; }
    fs::create_directory_symlink(drv0, dev0 / "driver");
    fs::create_directory_symlink(grp0, dev0 / "iommu_group");

    auto devs = enumerate_pci_sysfs(pci_root);
    assert(devs.size() == 1);
    assert(devs[0].address == "0000:03:00.0");
    assert(devs[0].vendor_id == 0x1093);
    assert(devs[0].device_id == 0x70b8);
    assert(devs[0].pci_class == 0xff0000);
    assert(devs[0].driver == "vfio-pci");
    assert(devs[0].iommu_group == "12");
    assert(devs[0].vfio_bound);

    fs::remove_all(base);
    std::cout << "tiers: ok\n";
}
