#include "longene/trace.hpp"

#include "longene/app_library.hpp"
#include "longene/classify.hpp"
#include "longene/service_shim.hpp"
#include "longene/store.hpp"
#include "longene/tiers.hpp"
#include "longene/usb.hpp"
#include "longene/usb_setup.hpp"
#include "longene/version.hpp"
#include "longene/wine_installer.hpp"

#include <cstdio>
#include <ctime>
#include <sstream>
#include <sys/utsname.h>
#include <unistd.h>

namespace longene {

std::string build_diagnostic_report() {
    std::ostringstream out;
    std::time_t now = std::time(nullptr);
    char ts[64] = {};
    if (struct tm* tm = std::gmtime(&now))
        std::strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", tm);

    struct utsname u{};
    ::uname(&u);

    auto wine = detect_wine_install_plan();
    auto usb_st = inspect_usb_and_ccid_status();
    auto devices = enumerate_usb_sysfs();
    auto pci = enumerate_pci_sysfs();
    DriverStore store(default_store_path());
    auto drivers = store.list();
    AppLibrary apps;
    auto saved_apps = apps.list();

    out << "=== PlugWine (Longene-ng) Sanitized Support Report ===\n"
        << "Generated UTC : " << ts << "\n"
        << "Version       : " << kVersion << " (" << kCodename << ")\n"
        << "Host OS       : " << u.sysname << " " << u.release << " (" << u.machine << ")\n"
        << "Privacy note  : Contains capability & device metadata only. No licence keys or private files.\n\n";

    out << "[1. Readiness]\n"
        << "  Wine        : " << (wine.wine_installed ? "ok (" + wine.wine_path + ")" : "missing") << "\n"
        << "  Pkg Manager : " << (wine.distro_manager.empty() ? "none" : wine.distro_manager) << "\n"
        << "  USB sysfs   : " << (::access("/sys/bus/usb/devices", F_OK) == 0 ? "ok" : "missing") << "\n"
        << "  usbfs nodes : " << (::access("/dev/bus/usb", F_OK) == 0 ? "ok" : "missing") << "\n"
        << "  udev rules  : " << (usb_st.udev_rule_installed ? "installed" : "not installed") << "\n"
        << "  Smart Card  : " << usb_st.pcscd_summary << "\n"
        << "  Tier 3 VFIO : " << check_tier3_readiness().summary << "\n"
        << "  Tier 4 VM   : " << check_tier4_readiness("/dev", false).summary << "\n\n";

    out << "[2. USB Devices (" << devices.size() << ")]\n";
    if (devices.empty()) {
        out << "  (none detected)\n";
    } else {
        for (const auto& d : devices) {
            auto c = classify(d);
            char id[16];
            std::snprintf(id, sizeof(id), "%04x:%04x", d.vendor_id, d.product_id);
            out << "  " << id << "  " << (d.product.empty() ? "(unnamed)" : d.product)
                << "  [" << tier_name(c.tier) << "]  " << c.reason << "\n";
        }
    }
    out << "\n[3. PCI Devices (" << pci.size() << ")]\n";
    for (size_t i = 0; i < pci.size() && i < 24; ++i) {
        const auto& p = pci[i];
        char id[16];
        std::snprintf(id, sizeof(id), "%04x:%04x", p.vendor_id, p.device_id);
        out << "  " << p.address << "  " << id
            << "  drv=" << (p.driver.empty() ? "-" : p.driver)
            << "  iommu=" << (p.iommu_group.empty() ? "-" : p.iommu_group) << "\n";
    }

    out << "\n[4. Installed Drivers (" << drivers.size() << ")]\n";
    if (drivers.empty()) {
        out << "  (none installed)\n";
    } else {
        for (const auto& d : drivers) {
            std::string problem;
            bool ok = store.verify(d, problem);
            out << "  " << d.info.provider << " " << d.info.driver_version
                << " [" << d.id << "] " << (ok ? "verified" : "FAILED: " + problem) << "\n";
        }
    }

    out << "\n[5. Licence Services]\n";
    for (const auto& p : known_service_profiles()) {
        bool up = p.tcp_port ? tcp_port_ready("127.0.0.1", p.tcp_port, 35) : false;
        out << "  " << p.name << " (" << p.service << ", port " << p.tcp_port << "): "
            << (up ? "LISTENING" : "not listening") << "\n";
    }

    out << "\n[6. Saved Apps (" << saved_apps.size() << ")]\n";
    for (const auto& a : saved_apps) {
        out << "  " << a.name << " [bridge_dlls=" << (a.bridge_dlls ? "on" : "off")
            << ", custom_prefix=" << (a.wine_prefix.empty() ? "no" : "yes") << "]\n";
    }
    return out.str();
}

}  // namespace longene
