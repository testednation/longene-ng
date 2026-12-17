#pragma once
#include <cstdint>
#include <string>

namespace longene {

// What the broker knows about a device/driver pair before routing it.
// Populated from sysfs/udev, the INF, and static analysis of the .sys.
struct DeviceInfo {
    uint16_t vendor_id = 0;
    uint16_t product_id = 0;
    uint8_t usb_class = 0;     // bDeviceClass (0 = per-interface)
    uint8_t usb_subclass = 0;
    uint8_t usb_protocol = 0;
    std::string product;
    std::string manufacturer;
    std::string serial;      // USB serial string, if the device has one
    std::string sysfs_path;  // e.g. /sys/bus/usb/devices/1-2, if known

    bool has_vendor_sys = false;       // INF installs a kernel driver
    bool is_kmdf = false;              // driver imports WDFLDR
    bool is_winusb = false;            // app talks WinUSB, no vendor .sys
    bool is_storage_filter = false;    // sits in the storage stack
    bool is_whole_machine_filter = false;  // anti-cheat / security filter
    bool anti_tamper = false;          // verifies a real Windows kernel
    bool needs_dma = false;
    bool needs_irq = false;
    bool needs_precise_timing = false;
};

enum class Tier {
    Native = 0,          // Linux driver + Wine only
    ApiShim = 1,         // WinUSB/HID/serial shim, no vendor .sys
    HostedDriver = 2,    // vendor .sys in sandboxed driver host
    KernelAssisted = 3,  // Tier 2 + VFIO/UIO + optional longene.ko
    MicroVm = 4,         // real Windows kernel in KVM, passthrough
    Unsupported = -1,
};

struct Classification {
    Tier tier;
    std::string reason;
};

const char* tier_name(Tier tier);

}  // namespace longene
