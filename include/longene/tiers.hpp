#pragma once
// Tier 3 (VFIO/kernel-assisted) and Tier 4 (KVM micro-VM) readiness
// and planning. These tiers are policy-gated off by default; this
// layer answers "could this machine do it, and exactly what would
// run?" in plain language before anything is enabled.
#include <filesystem>
#include <string>
#include <vector>

namespace longene {

struct TierReadiness {
    bool ready = false;
    std::vector<std::string> checks;   // "ok: ..." / "missing: ..."
    std::string summary;               // plain language
};

TierReadiness check_tier3_readiness(
    const std::filesystem::path& sys_root = "/sys",
    const std::filesystem::path& dev_root = "/dev");
TierReadiness check_tier4_readiness(
    const std::filesystem::path& dev_root = "/dev",
    bool qemu_on_path = false);

// Build the exact QEMU command line for a Tier 4 micro-VM with one
// USB device passed through. Pure function: reviewed before running,
// never executed implicitly.
std::vector<std::string> micro_vm_command(const std::string& windows_image,
                                          uint16_t vendor_id,
                                          uint16_t product_id,
                                          int memory_mb = 2048,
                                          int cpus = 2);

// Tier 3 PCI/VFIO device probe (read-only sysfs scan).
struct PciDevice {
    std::string address;        // e.g. "0000:03:00.0"
    uint16_t vendor_id = 0;
    uint16_t device_id = 0;
    uint32_t pci_class = 0;     // 24-bit class code
    std::string driver;         // currently bound Linux driver, if any
    std::string iommu_group;    // IOMMU group number, if present
    bool vfio_bound = false;    // bound to vfio-pci
};

std::vector<PciDevice> enumerate_pci_sysfs(
    const std::filesystem::path& sys_pci_root = "/sys/bus/pci/devices");

}  // namespace longene
