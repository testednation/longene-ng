#include "longene/tiers.hpp"
#include <cstdio>

namespace fs = std::filesystem;
namespace longene {
namespace {
bool path_exists(const fs::path& p) {
    std::error_code ec;
    return fs::exists(p, ec);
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

}  // namespace longene
