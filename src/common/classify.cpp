#include "longene/classify.hpp"

namespace longene {

const char* tier_name(Tier tier) {
    switch (tier) {
        case Tier::Native: return "Tier 0 (native)";
        case Tier::ApiShim: return "Tier 1 (API shim)";
        case Tier::HostedDriver: return "Tier 2 (hosted driver)";
        case Tier::KernelAssisted: return "Tier 3 (kernel-assisted)";
        case Tier::MicroVm: return "Tier 4 (micro-VM)";
        case Tier::Unsupported: return "unsupported";
    }
    return "unknown";
}

Classification classify(const DeviceInfo& info) {
    if (info.is_whole_machine_filter) {
        return {Tier::Unsupported,
                "whole-machine kernel filter (anti-cheat/security/DRM) is out of scope"};
    }
    if (info.is_storage_filter) {
        return {Tier::MicroVm,
                "storage-stack filter driver needs a real Windows kernel"};
    }
    if (info.anti_tamper) {
        return {Tier::MicroVm,
                "driver verifies a real Windows kernel; route to micro-VM"};
    }
    if (info.has_vendor_sys && (info.needs_dma || info.needs_irq ||
                                info.needs_precise_timing)) {
        return {Tier::KernelAssisted,
                "vendor driver needs DMA/IRQ/precise timing (VFIO + kernel shim)"};
    }
    if (info.has_vendor_sys) {
        return {Tier::HostedDriver,
                info.is_kmdf ? "KMDF vendor driver hosted in sandbox"
                             : "WDM vendor driver hosted in sandbox"};
    }
    if (info.is_winusb) {
        return {Tier::ApiShim, "WinUSB device, no vendor kernel driver"};
    }
    // USB class codes with good native Linux support.
    switch (info.usb_class) {
        case 0x03: return {Tier::Native, "HID class (hidraw)"};
        case 0x02: return {Tier::Native, "CDC communications class"};
        case 0x08: return {Tier::Native, "mass storage class (verify no filter driver)"};
        case 0x0b: return {Tier::Native, "smart-card class (PC/SC)"};
        case 0xe0: return {Tier::Native, "wireless controller class"};
        default: break;
    }
    if (info.usb_class == 0xff) {
        return {Tier::HostedDriver,
                "vendor-specific USB class; Tier 2 candidate once its driver is installed"};
    }
    return {Tier::ApiShim, "unknown class; probe with API shim first"};
}

}  // namespace longene
