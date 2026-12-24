#include "longene/tiers.hpp"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <fstream>

namespace fs = std::filesystem;
namespace longene {
namespace {
bool path_exists(const fs::path& p) {
    std::error_code ec;
    return fs::exists(p, ec);
}
std::string read_line(const fs::path& p) {
    std::ifstream in(p);
    std::string s;
    std::getline(in, s);
    return s;
}
uint32_t parse_hex(const std::string& s) {
    if (s.empty()) return 0;
    return static_cast<uint32_t>(std::strtoul(s.c_str(), nullptr, 16));
}
}  // namespace

TierReadiness check_tier3_readiness(const fs::path& sys_root,
                                    const fs::path& dev_root) {
    TierReadiness r;
    bool vfio = path_exists(dev_root / "vfio" / "vfio");
    bool iommu = path_exists(sys_root / "kernel" / "iommu_groups");
    bool module = path_exists(sys_root / "module" / "longene");
    r.checks.push_back(std::string(vfio ? "ok: " : "missing: ") +
                       "VFIO device (/dev/vfio/vfio)");
    r.checks.push_back(std::string(iommu ? "ok: " : "missing: ") +
                       "IOMMU groups (enable VT-d/AMD-Vi in firmware)");
    r.checks.push_back(std::string(module ? "ok: " : "optional: ") +
                       "longene.ko kernel shim (IRQ/timing only)");
    r.ready = vfio && iommu;
    r.summary = r.ready
        ? "Tier 3 is possible on this machine. It stays off until you "
          "set allow_tier3=true in the policy file."
        : "Tier 3 is not ready: DMA-capable devices need VFIO plus an "
          "IOMMU so a buggy driver cannot touch the rest of your RAM.";
    return r;
}

TierReadiness check_tier4_readiness(const fs::path& dev_root,
                                    bool qemu_on_path) {
    TierReadiness r;
    bool kvm = path_exists(dev_root / "kvm");
    r.checks.push_back(std::string(kvm ? "ok: " : "missing: ") +
                       "KVM (/dev/kvm)");
    r.checks.push_back(std::string(qemu_on_path ? "ok: " : "missing: ") +
                       "QEMU installed");
    r.ready = kvm && qemu_on_path;
    r.summary = r.ready
        ? "Tier 4 micro-VM is possible. It stays off until you set "
          "allow_tier4=true and provide a licensed Windows image."
        : "Tier 4 needs KVM and QEMU, plus your own licensed Windows "
          "image. Nothing is downloaded automatically.";
    return r;
}

std::vector<std::string> micro_vm_command(const std::string& windows_image,
                                          uint16_t vendor_id,
                                          uint16_t product_id,
                                          int memory_mb, int cpus) {
    char usb[64];
    std::snprintf(usb, sizeof(usb), "usb-host,vendorid=0x%04x,productid=0x%04x",
                  vendor_id, product_id);
    return {"qemu-system-x86_64",
            "-machine", "q35,accel=kvm",
            "-cpu", "host",
            "-m", std::to_string(memory_mb),
            "-smp", std::to_string(cpus),
            "-drive", "file=" + windows_image + ",format=qcow2,if=virtio",
            "-device", "qemu-xhci",
            "-device", usb,
            "-display", "none",
            "-serial", "none",
            "-monitor", "none"};
}

std::vector<PciDevice> enumerate_pci_sysfs(const fs::path& sys_pci_root) {
    std::vector<PciDevice> out;
    std::error_code ec;
    if (!fs::is_directory(sys_pci_root, ec)) return out;
    for (const auto& entry : fs::directory_iterator(sys_pci_root, ec)) {
        fs::path dir = entry.path();
        std::string vstr = read_line(dir / "vendor");
        std::string dstr = read_line(dir / "device");
        if (vstr.empty() || dstr.empty()) continue;
        PciDevice dev;
        dev.address = dir.filename().string();
        dev.vendor_id = static_cast<uint16_t>(parse_hex(vstr));
        dev.device_id = static_cast<uint16_t>(parse_hex(dstr));
        dev.pci_class = parse_hex(read_line(dir / "class"));
        fs::path drv_link = fs::read_symlink(dir / "driver", ec);
        if (!ec) {
            dev.driver = drv_link.filename().string();
            dev.vfio_bound = (dev.driver == "vfio-pci");
        }
        ec.clear();
        fs::path iommu_link = fs::read_symlink(dir / "iommu_group", ec);
        if (!ec) dev.iommu_group = iommu_link.filename().string();
        out.push_back(std::move(dev));
    }
    std::sort(out.begin(), out.end(),
              [](const PciDevice& a, const PciDevice& b) {
                  return a.address < b.address;
              });
    return out;
}

}  // namespace longene
