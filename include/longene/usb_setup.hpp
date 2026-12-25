#pragma once
// PlugWine 1-click USB permissions (udev rules) & Smart Card (PC/SC CCID) setup.
#include <string>
#include <vector>

namespace longene {

struct UsbSetupStatus {
    bool udev_rule_installed = false;
    bool in_plugdev = false;
    bool in_dialout = false;
    bool pcscd_installed = false;
    bool pcscd_running = false;
    int ccid_readers = 0;
    std::vector<std::string> udev_fix_cmd;
    std::vector<std::string> pcscd_install_cmd;
    std::string usb_summary;
    std::string pcscd_summary;
};

struct SetupActionResult {
    bool ok = false;
    std::string message;
};

// Default udev rules granting local active desktop sessions access to known
// hardware licence dongles & USB-serial adapters without running apps as root.
std::string default_udev_rules_content();

// Inspect host udev rules, group membership, and PC/SC smart-card status.
UsbSetupStatus inspect_usb_and_ccid_status(const char* path_override = nullptr);

// Install udev rules + reload udevadm via pkexec/sudo (never shell).
SetupActionResult apply_usb_permissions_fix(bool dry_run = false);

// Install pcscd smart-card daemon inline via system package manager.
SetupActionResult install_pcscd_inline(bool dry_run = false);

}  // namespace longene
