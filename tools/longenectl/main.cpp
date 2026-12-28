// longenectl -- user CLI. M0: probe / doctor / install-scan / run --dry-run.
#include "longene/broker.hpp"
#include "longene/classify.hpp"
#include "longene/irp.hpp"
#include "longene/kernel.hpp"
#include "longene/store.hpp"
#include "longene/tiers.hpp"
#include "longene/installer.hpp"
#include "longene/serial.hpp"
#include "longene/vm.hpp"
#include "longene/service_shim.hpp"
#include "longene/software_dongle.hpp"
#include "longene/synthetic.hpp"
#include "../../wine-client/device_client.h"
#include "longene/app_library.hpp"
#include "longene/bottles.hpp"
#include "longene/compat.hpp"
#include "longene/gui.hpp"
#include "longene/hw_backends.hpp"
#include "longene/msix.hpp"
#include "longene/net_relay.hpp"
#include "longene/usb.hpp"
#include "longene/usb_setup.hpp"
#include "longene/pe.hpp"
#include "longene/subsystems.hpp"
#include "longene/trace.hpp"
#include "longene/version.hpp"
#include "longene/webview2.hpp"
#include "longene/wine_installer.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <regex>
#include <string>
#include <thread>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace fs = std::filesystem;
using namespace longene;

static void usage() {
    std::cout
        << "PlugWine " << kVersion << " (powered by Longene-ng) -- 1-click Windows hardware & dongle bridge for Linux\n"
        << "\nNew here? Just run:  plugwine   (or: longenectl gui)\n"
        << "\nEveryday commands:\n"
        << "  plugwine / longenectl gui          open the 1-click beginner graphical interface\n"
        << "  longenectl start                   friendly setup check + what to do next\n"
        << "  longenectl install-wine [--portable] [--dry-run]  download/install Wine inline\n"
        << "  longenectl fix-usb [--dry-run]     1-click USB dongle & serial udev permissions fix\n"
        << "  longenectl install-pcscd [--dry-run]  install Smart Card (CCID/winscard) support\n"
        << "  longenectl bottle [list|recipes|create|install|remove]  isolated per-app Wine bottles & CrossTie-style recipes\n"
        << "  longenectl subsystems [list|enable|disable|audit <app.exe>]  Windows 10/11 subsystem translation layers\n"
        << "  longenectl webview2 [status|setup] [--prefix <dir>] [--cab <file>]  fix black WebView2 login screens\n"
        << "  longenectl msix [inspect|unpack] <file.msix> [--out <dir>] [--save]  safely unpack .msix/.appx apps\n"
        << "  longenectl apps [list|add|remove|shortcut]  manage saved 1-click Windows apps\n"
        << "  longenectl discover [host...]      scan localhost & LAN hosts for licence servers\n"
        << "  longenectl share [--bind IP] [--port 19470] [--token <t>]  share local dongle over TCP\n"
        << "  longenectl connect <host:port> [--token <t>]  connect local apps to a remote PlugWine host\n"
        << "  longenectl hw-probe                list USB, hidraw, serial tty, parport + Compat DB recipes\n"
        << "  longenectl demo                    see a pretend dongle work, step by step (no hardware needed)\n"
        << "  longenectl software-dongle         plug in the pretend dongle for real programs to talk to\n"
        << "  longenectl probe                   list plugged-in USB devices in plain language\n"
        << "  longenectl pci-probe               list PCI devices + IOMMU/VFIO status (Tier 3)\n"
        << "  longenectl doctor                  check this computer is ready, with fixes for anything missing\n"
        << "  longenectl trace [--out <file>]    generate a sanitized diagnostic support report\n"
        << "\nAdvanced commands:\n"
        << "  longenectl install <dir>           install a vendor driver folder (INF/.sys/.cat)\n"
        << "  longenectl drivers                 list installed drivers\n"
        << "  longenectl plan                    what will happen for each plugged-in device\n"
        << "  longenectl check-installer <file>  will this dongle maker's installer work here?\n"
        << "  longenectl extract-installer <file> [--out <dir>] [--force]  unpack its driver payload (never runs it)\n"
        << "  longenectl service-shim            list/test/proxy/supervise Windows licence services\n"
        << "  longenectl vm check|plan|create|quickstart|rdp|launch-app  Tier 4 KVM micro-VM & Seamless RemoteApp\n"
        << "  longenectl run [--bridge-dlls] [--bottle <id>] [--prefix <dir>] <exe>  run a Windows program under Wine\n"
        << "  longenectl --version\n";
}

static int cmd_demo() {
    std::cout << "Pretend-dongle demo -- no hardware needed.\n"
              << "This shows the path a real dongle will take once M2 lands.\n\n";
    IrpEngine engine;
    auto driver = std::make_shared<synthetic::DongleDriver>("DEMO-0001");
    engine.attach(synthetic::kDevicePath, driver);

    std::cout << "1. You plug the dongle in. Longene notices and starts its driver...\n";
    auto st = engine.pnp(synthetic::kDevicePath, PnpMinor::StartDevice);
    std::cout << "   Driver started: " << status_explain(st) << ".\n";

    std::vector<uint8_t> out;
    std::cout << "2. The Windows program asks: \"which dongle is this?\"\n";
    st = engine.device_io_control(synthetic::kDevicePath,
                                  synthetic::kIoctlGetSerial, {}, out, 64);
    std::cout << "   Dongle answered: " << std::string(out.begin(), out.end())
              << " (" << status_explain(st) << ").\n";

    std::cout << "3. The program sends a check value; the dongle must answer it.\n";
    std::vector<uint8_t> check = {'h', 'e', 'l', 'l', 'o'};
    st = engine.device_io_control(synthetic::kDevicePath, synthetic::kIoctlEcho,
                                  check, out, 64);
    std::cout << "   Answer came back intact: "
              << (out == check ? "yes" : "NO") << ".\n";

    std::cout << "4. Behind the scenes, the driver uses named objects,\n"
              << "   events and timers -- the same building blocks a real\n"
              << "   Windows driver expects (new in 0.2.0):\n";
    {
        kernel::ObjectManager objects;
        kernel::Handle handle;
        objects.create(R"(\Device\SyntheticDongle0)", kernel::ObjectType::Device, handle);
        objects.create_symbolic_link(R"(\DosDevices\DNG0)", R"(\Device\SyntheticDongle0)");
        kernel::Handle opened;
        auto ost = objects.open(R"(\DosDevices\DNG0)", opened);
        std::cout << "   Program opens the friendly name, reaches the device: "
                  << status_explain(ost) << ".\n\n";
    }

    std::cout << "5. You unplug the dongle mid-work. Nothing crashes; the\n"
              << "   program just gets a clear message:\n";
    engine.pnp(synthetic::kDevicePath, PnpMinor::SurpriseRemoval);
    st = engine.device_io_control(synthetic::kDevicePath,
                                  synthetic::kIoctlGetSerial, {}, out, 64);
    std::cout << "   \"" << status_explain(st) << "\"\n\n"
              << "That is the whole idea: real driver, real dongle, no reboot,\n"
              << "and plain-language messages when something goes wrong.\n";
    return 0;
}

static int cmd_start();  // defined after cmd_doctor

static int cmd_probe() {
    auto devices = enumerate_usb_sysfs();
    if (devices.empty()) {
        std::cout << "No USB devices found in /sys/bus/usb/devices\n";
        return 0;
    }
    std::printf("%-9s %-38s %-24s %s\n", "VID:PID", "Device", "Tier", "Why");
    for (const auto& d : devices) {
        char id[16];
        std::snprintf(id, sizeof(id), "%04x:%04x", d.vendor_id, d.product_id);
        std::string name = d.manufacturer.empty() ? d.product
                                                  : d.manufacturer + " " + d.product;
        if (name.size() > 38) name = name.substr(0, 37) + "~";
        auto c = classify(d);
        std::printf("%-9s %-38s %-24s %s\n", id, name.c_str(), tier_name(c.tier),
                    c.reason.c_str());
        DriverStore store(default_store_path());
        for (const auto& match : store.find_for_usb(d.vendor_id, d.product_id))
            std::cout << "           driver installed: " << match.info.provider
                      << " " << match.info.driver_version << "\n";
    }
    std::cout << "\nTip: install a vendor driver with 'longenectl install <folder>', "
                 "(longenectl install).\n";
    return 0;
}

static int cmd_pci_probe() {
    auto devices = enumerate_pci_sysfs();
    if (devices.empty()) {
        std::cout << "No PCI devices found in /sys/bus/pci/devices\n";
        return 0;
    }
    std::printf("%-14s %-10s %-8s %-18s %-6s %s\n",
                "Address", "VID:DID", "Class", "Driver", "IOMMU", "Tier 3");
    for (const auto& d : devices) {
        char id[16], cls[12];
        std::snprintf(id, sizeof(id), "%04x:%04x", d.vendor_id, d.device_id);
        std::snprintf(cls, sizeof(cls), "0x%06x", d.pci_class);
        const char* t3 = d.vfio_bound ? "vfio-ready"
                         : !d.iommu_group.empty() ? "iommu-present"
                                                  : "no-iommu";
        std::printf("%-14s %-10s %-8s %-18s %-6s %s\n",
                    d.address.c_str(), id, cls,
                    d.driver.empty() ? "-" : d.driver.c_str(),
                    d.iommu_group.empty() ? "-" : d.iommu_group.c_str(), t3);
    }
    std::cout << "\n" << check_tier3_readiness().summary << "\n";
    return 0;
}

static bool exists(const char* p) { return ::access(p, F_OK) == 0; }

static int cmd_doctor() {
    auto line = [](const char* name, bool ok, const char* hint) {
        std::printf("  [%s] %-28s %s\n", ok ? "ok" : "--", name, ok ? "" : hint);
    };
    std::string wine_bin = find_wine_binary();
    auto usb_st = inspect_usb_and_ccid_status();
    auto wh = inspect_wine_runtime_health();
    auto wv = inspect_webview2_status();
    auto aud = inspect_audio_bridge_status();
    auto vmh = inspect_vm_host_readiness();
    std::cout << "PlugWine / longenectl doctor (" << kVersion << ")\n";
    line("USB sysfs", exists("/sys/bus/usb/devices"), "no USB bus visible");
    line("usbfs nodes", exists("/dev/bus/usb"), "Tier 2 USB backends need /dev/bus/usb");
    line("USB udev rules", usb_st.udev_rule_installed,
         "run 'longenectl fix-usb' (or click 'Fix USB Permissions' in GUI)");
    line("Wine", !wine_bin.empty(),
         "run 'longenectl install-wine' (or '--portable' with no password)");
    line("Wine 32-bit (WoW64/wine32)", wh.wine32_ready,
         "optional for 32-bit Windows apps; install wine32 or Portable WoW64 Wine");
    line("VC++ Runtime (vcrun)", wh.vcrun_present,
         "optional; install via winetricks vcrun2022 if an app needs vcruntime140.dll");
    line("WebView2 Wine Fix", wv.reg_workaround_present,
         "optional; run 'plugwine webview2 setup' to fix black login screens (Quicken/CAD)");
    line("Smart Card (PC/SC CCID)", usb_st.pcscd_running,
         "optional for CCID dongles; run 'longenectl install-pcscd'");
    line("Pro-Audio ASIO (WineASIO)", aud.wineasio_present,
         "optional for Pro Tools/Cubase/DAWs; install pipewire-jack + wineasio");
    line("KVM", vmh.kvm_ok, "Tier 4 micro-VM needs /dev/kvm");
    line("QEMU + FreeRDP (Tier 4)", vmh.qemu_ok && vmh.freerdp_ok,
         vmh.install_hint.c_str());
    line("VFIO", exists("/dev/vfio/vfio"), "Tier 3 PCI/DMA needs VFIO + IOMMU");
    line("IOMMU groups", exists("/sys/kernel/iommu_groups"),
         "enable VT-d/AMD-Vi for Tier 3/4 DMA containment");
    line("PREEMPT_RT", exists("/sys/kernel/realtime"),
         "optional; needed only for tight industrial timing");
    line("longene.ko", exists("/sys/module/longene"),
         "optional kernel shim not loaded (Tiers 0-2/4 still work)");
    std::cout << "\n" << check_tier3_readiness().summary << "\n"
              << vmh.summary << "\n"
              << "\nReady for: 1-click GUI ('plugwine'), App Bottles & Recipes, WebView2 fix,\n"
                 "safe MSIX unpacker, WinUSB/HID/SetupAPI/WinSCard/serial shims. See docs/WINE_GAPS.md.\n";
    return 0;
}

static int cmd_install_wine(int argc, char** argv) {
    bool prefer_portable = false;
    bool force_system = false;
    bool dry_run = false;
    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--portable") prefer_portable = true;
        else if (arg == "--system") force_system = true;
        else if (arg == "--dry-run") dry_run = true;
        else {
            std::cout << "Usage: longenectl install-wine [--portable] [--system] [--dry-run]\n"
                      << "  --portable   download a self-contained portable Wine build (no password needed)\n"
                      << "  --system     install via your Linux package manager (apt/dnf/pacman/zypper)\n"
                      << "  --dry-run    show what would be installed without downloading anything\n";
            return arg == "--help" || arg == "-h" ? 0 : 2;
        }
    }
    auto plan = detect_wine_install_plan();
    if (dry_run) {
        std::cout << "Wine install plan:\n"
                  << "  currently installed: " << (plan.wine_installed ? "yes (" + plan.wine_path + ")" : "no") << "\n"
                  << "  package manager:     " << (plan.distro_manager.empty() ? "(none detected)" : plan.distro_manager) << "\n";
        if (!plan.system_cmd.empty()) {
            std::cout << "  system command:      ";
            for (const auto& a : plan.system_cmd) std::cout << a << " ";
            std::cout << "\n";
        }
        std::cout << "  portable build URL:  " << plan.portable_url << "\n"
                  << "  portable directory:  " << plan.portable_dir.string() << "\n"
                  << "  summary:             " << plan.summary << "\n";
        return 0;
    }
    auto on_log = [](const std::string& line) {
        std::cout << "  " << line << "\n" << std::flush;
    };
    WineInstallResult res;
    if (prefer_portable) {
        res = install_wine_portable(plan, on_log);
    } else if (force_system) {
        res = install_wine_system(plan, on_log);
    } else {
        res = install_wine_auto(false, on_log);
    }
    std::cout << res.message << "\n";
    return res.ok ? 0 : 1;
}

static int cmd_fix_usb(int argc, char** argv) {
    bool dry_run = argc >= 3 && std::string(argv[2]) == "--dry-run";
    auto res = apply_usb_permissions_fix(dry_run);
    std::cout << res.message << "\n";
    return res.ok ? 0 : 1;
}

static int cmd_install_pcscd(int argc, char** argv) {
    bool dry_run = argc >= 3 && std::string(argv[2]) == "--dry-run";
    auto res = install_pcscd_inline(dry_run);
    std::cout << res.message << "\n";
    return res.ok ? 0 : 1;
}

static int cmd_trace(int argc, char** argv) {
    std::string out_file;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--out" && i + 1 < argc) out_file = argv[++i];
    }
    std::string report = build_diagnostic_report();
    if (!out_file.empty()) {
        std::ofstream f(out_file, std::ios::trunc);
        if (!f) {
            std::cout << "Could not write diagnostic report to " << out_file << "\n";
            return 1;
        }
        f << report;
        std::cout << "Wrote sanitized PlugWine support report to " << out_file << "\n";
        return 0;
    }
    std::cout << report;
    return 0;
}

static int cmd_apps(int argc, char** argv) {
    AppLibrary lib;
    std::string sub = argc >= 3 ? argv[2] : "list";
    if (sub == "list") {
        auto apps = lib.list();
        if (apps.empty()) {
            std::cout << "No saved Windows apps yet. Add one via 'longenectl apps add <app.exe>' or in 'plugwine'.\n";
            return 0;
        }
        for (const auto& a : apps) {
            std::cout << "  [" << a.id << "] " << a.name << " -> " << a.exe_path
                      << (a.bridge_dlls ? " (WinUSB/HID/SetupAPI/WinSCard bridge)" : "") << "\n";
        }
        return 0;
    }
    if (sub == "add" && argc >= 4) {
        SavedApp app;
        app.exe_path = argv[3];
        for (int i = 4; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--name" && i + 1 < argc) app.name = argv[++i];
            else if (a == "--prefix" && i + 1 < argc) app.wine_prefix = argv[++i];
            else if (a == "--no-bridge") app.bridge_dlls = false;
        }
        auto saved = lib.save(std::move(app));
        std::cout << "Saved app [" << saved.id << "] " << saved.name << " -> " << saved.exe_path << "\n";
        return 0;
    }
    if (sub == "remove" && argc >= 4) {
        bool ok = lib.remove(argv[3]);
        std::cout << (ok ? "Removed saved app.\n" : "App id not found.\n");
        return ok ? 0 : 1;
    }
    if (sub == "shortcut" && argc >= 4) {
        auto found = lib.find(argv[3]);
        if (!found) {
            std::cout << "App id not found.\n";
            return 1;
        }
        std::error_code ec;
        fs::path self = fs::read_symlink("/proc/self/exe", ec);
        std::string bin = ec || self.empty() ? "plugwine" : self.string();
        std::string err;
        auto desk = create_app_desktop_shortcut(*found, bin, err);
        if (desk.empty()) {
            std::cout << err << "\n";
            return 1;
        }
        std::cout << "Created desktop menu shortcut: " << desk.string() << "\n";
        return 0;
    }
    std::cout << "Usage: longenectl apps [list | add <app.exe> [--name <n>] [--prefix <dir>] [--no-bridge] | remove <id> | shortcut <id>]\n";
    return 2;
}

static int cmd_discover(int argc, char** argv) {
    std::vector<std::string> hosts;
    for (int i = 2; i < argc; ++i) hosts.emplace_back(argv[i]);
    auto found = discover_licence_servers(hosts);
    if (found.empty()) {
        std::cout << "No active licence servers found on 127.0.0.1"
                  << (hosts.empty() ? "" : " or specified hosts") << ".\n";
        return 0;
    }
    std::cout << "Discovered licence servers (" << found.size() << "):\n";
    for (const auto& s : found) {
        std::cout << "  " << s.host << ":" << s.port << "  " << s.name
                  << " (" << s.service << ")" << (s.local ? " [local]" : " [LAN]")
                  << "\n    bridge: plugwine service-shim --proxy " << s.port
                  << " " << s.host << ":" << s.port << "\n";
    }
    return 0;
}

static int cmd_share(int argc, char** argv) {
    std::string bind_ip = "0.0.0.0";
    uint16_t port = 19470;
    std::string token;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--bind" && i + 1 < argc) bind_ip = argv[++i];
        else if (a == "--port" && i + 1 < argc) port = static_cast<uint16_t>(std::stoi(argv[++i]));
        else if (a == "--token" && i + 1 < argc) token = argv[++i];
    }
    RemoteBrokerServer srv;
    std::string err = srv.start(bind_ip, port, default_broker_socket(), token);
    if (!err.empty()) {
        std::cout << "Could not start PlugWine share server: " << err << "\n";
        return 1;
    }
    std::cout << "Sharing local PlugWine broker (" << default_broker_socket().string()
              << ") on " << bind_ip << ":" << srv.port()
              << (token.empty() ? " (no token)" : " (token protected)")
              << "\nOn a remote Linux machine, run:\n"
              << "  plugwine connect <this-ip>:" << srv.port()
              << (token.empty() ? "" : " --token <token>") << "\n"
              << "Press Ctrl-C to stop.\n" << std::flush;
    for (;;) ::pause();
    return 0;
}

static int cmd_connect(int argc, char** argv) {
    if (argc < 3) {
        std::cout << "Usage: longenectl connect <host:port> [--token <secret>]\n";
        return 2;
    }
    std::string target = argv[2];
    size_t colon = target.find(':');
    if (colon == std::string::npos) {
        std::cout << "Expected <host:port>, e.g. 192.168.1.50:19470\n";
        return 2;
    }
    std::string host = target.substr(0, colon);
    uint16_t port = static_cast<uint16_t>(std::stoi(target.substr(colon + 1)));
    std::string token;
    for (int i = 3; i < argc; ++i) {
        if (std::string(argv[i]) == "--token" && i + 1 < argc) token = argv[++i];
    }
    RemoteBrokerClient cli;
    std::string err = cli.start(default_broker_socket(), host, port, token);
    if (!err.empty()) {
        std::cout << "Could not start PlugWine remote relay: " << err << "\n";
        return 1;
    }
    std::cout << "Connected local broker socket " << default_broker_socket().string()
              << " -> " << host << ":" << port
              << "\nWindows apps launched with 'plugwine run' will now use the remote dongle.\n"
              << "Press Ctrl-C to disconnect.\n" << std::flush;
    for (;;) ::pause();
    return 0;
}

static int cmd_hw_probe() {
    auto compat = builtin_compat_db();
    auto usbs = enumerate_usb_sysfs();
    auto hidraws = enumerate_hidraw();
    auto serials = enumerate_serial();
    auto parports = enumerate_parports();

    std::cout << "PlugWine Hardware Probe (Compat DB: " << compat.size() << " known devices)\n\n";
    std::cout << "[USB Devices: " << usbs.size() << "]\n";
    for (const auto& d : usbs) {
        char id[16];
        std::snprintf(id, sizeof(id), "%04x:%04x", d.vendor_id, d.product_id);
        std::cout << "  " << id << "  " << (d.product.empty() ? "(unnamed)" : d.product) << "\n";
        if (auto c = lookup_compat(compat, d.vendor_id, d.product_id))
            std::cout << "    Compat DB (Tier " << c->tier << "): " << c->note << "\n";
    }
    std::cout << "\n[HIDRaw Nodes (/dev/hidraw*): " << hidraws.size() << "]\n";
    for (const auto& h : hidraws) {
        char id[16];
        std::snprintf(id, sizeof(id), "%04x:%04x", h.vendor_id, h.product_id);
        std::cout << "  " << h.dev_path << "  " << id << "  " << h.name << "\n";
    }
    std::cout << "\n[USB Serial Ports: " << serials.size() << "]\n";
    for (const auto& s : serials)
        std::cout << "  /dev/" << s.tty << "  " << s.identity << "\n";
    std::cout << "\n[Parallel Ports (/dev/parport*): " << parports.size() << "]\n";
    for (const auto& p : parports)
        std::cout << "  " << p.dev_path << "\n";
    return 0;
}


static int cmd_start() {
    std::cout << "Welcome to Longene-ng.\n"
              << "Goal: plug in your dongle or industrial device, open your\n"
              << "Windows program, and have it just work -- no reboot.\n\n"
              << "Step 1 of 3: checking this computer...\n\n";
    cmd_doctor();
    std::cout << "\nStep 2 of 3: looking for plugged-in devices...\n\n";
    cmd_probe();
    std::cout << "\nStep 3 of 3: what to do next\n"
              << "  * No hardware handy? Run:  longenectl demo\n"
              << "  * Have a vendor driver folder? Run:  longenectl install <folder>\n"
              << "  * Something looks wrong above? Each [--] line says how to fix it.\n"
              << "  * New to all this? Read docs/BEGINNERS.md -- it assumes nothing.\n\n"
              << "Honest status: " << kVersion << ". Probe/plan/install drivers, start hosted\n"
              << "drivers sandboxed, run programs with 'longenectl run'.\n";
    return 0;
}



static int cmd_software_dongle(int argc, char** argv) {
    fs::path socket_path = default_broker_socket();
    bool selftest = false;
    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--selftest") selftest = true;
        else if (arg == "--socket" && i + 1 < argc) socket_path = argv[++i];
        else {
            std::cout << "Usage: longenectl software-dongle [--selftest] "
                         "[--socket <path>]\n";
            return 2;
        }
    }
    SoftwareDongle dongle;
    dongle.plug_in();
    if (!selftest) {
        std::cout << "Software dongle plugged in (serial " << dongle.serial()
                  << ").\n"
                  << "Programs can open \\\\.\\SyntheticDongle via "
                  << socket_path.string() << "\n"
                  << "This is Longene's own pretend device for trying the "
                     "path --\n"
                  << "it cannot satisfy a real program's licence check "
                     "(docs/SOFTWARE_DONGLE.md).\n"
                  << "Press Ctrl-C to unplug it.\n";
        std::string error = serve_software_dongle(socket_path, dongle);
        if (!error.empty()) {
            std::cout << "Could not serve the software dongle: " << error
                      << "\n";
            return 1;
        }
        return 0;
    }
    // Self-test: serve on a private socket, talk to it with the exact
    // C client a Wine program would use, then shut down.
    fs::path test_socket =
        fs::temp_directory_path() / "longene-software-dongle-selftest.sock";
    std::string serve_error;
    std::thread server(
        [&] { serve_error = serve_software_dongle(test_socket, dongle, 3); });
    for (int i = 0; i < 200 && !fs::exists(test_socket); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    bool ok = fs::exists(test_socket) &&
              longene_client_connect(test_socket.c_str()) == 0;
    int handle = ok ? longene_client_open_device(R"(\\.\SyntheticDongle)") : -1;
    ok = ok && handle > 0;
    char out[64] = {};
    unsigned long returned = 0;
    if (ok)
        ok = longene_client_ioctl(handle, synthetic::kIoctlGetSerial, nullptr,
                                  0, out, sizeof(out), &returned) == 0;
    std::string serial(out, returned);
    const char check[] = "hello-dongle";
    if (ok)
        ok = longene_client_ioctl(handle, synthetic::kIoctlEcho, check,
                                  sizeof(check) - 1, out, sizeof(out),
                                  &returned) == 0 &&
             returned == sizeof(check) - 1 &&
             std::string(out, returned) == check;
    server.join();
    if (!ok || !serve_error.empty()) {
        std::cout << "Software dongle self-test FAILED"
                  << (serve_error.empty() ? "" : ": " + serve_error) << "\n";
        return 1;
    }
    std::cout << "Software dongle works end to end, no hardware needed:\n"
              << "  opened \\\\.\\SyntheticDongle over the broker socket\n"
              << "  dongle serial: " << serial << "\n"
              << "  echo check round-tripped intact\n"
              << "Run 'longenectl software-dongle' to leave it plugged in "
                 "for programs.\n";
    return 0;
}


static int cmd_check_installer(int argc, char** argv) {
    if (argc < 3) {
        std::cout << "Usage: longenectl check-installer <installer file> "
                     "[more files...]\n"
                  << "Checks a dongle maker's Windows installer without "
                     "running it.\n";
        return 2;
    }
    int rc = 0;
    for (int i = 2; i < argc; ++i) {
        std::ifstream in(argv[i], std::ios::binary);
        if (!in) {
            std::cout << argv[i] << ": cannot read this file\n";
            rc = 1;
            continue;
        }
        std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                                   std::istreambuf_iterator<char>());
        auto report = analyze_installer(bytes, argv[i]);
        std::cout << argv[i] << "\n"
                  << "  kind:    " << report.kind << " (" << bytes.size()
                  << " bytes)\n"
                  << "  verdict: " << verdict_name(report.verdict) << "\n";
        if (!report.embedded_files.empty()) {
            std::cout << "  driver files seen:";
            for (const auto& f : report.embedded_files) std::cout << " " << f;
            std::cout << "\n";
        }
        for (const auto& note : report.notes)
            std::cout << "  note: " << note << "\n";
        std::cout << "  " << report.explanation << "\n";
    }
    return rc;
}


static int cmd_extract_installer(int argc, char** argv) {
    if (argc < 3) {
        std::cout << "Usage: longenectl extract-installer <installer file> "
                     "[--out <folder>] [--force]\n"
                  << "Unpacks a ZIP or self-extracting-ZIP driver payload "
                     "without running\nany vendor code, then tells you the "
                     "exact next command. Formats that\ncannot be unpacked "
                     "yet (MSI, WiX Burn, NSIS, Inno, InstallShield) get "
                     "plain-\nlanguage guidance instead -- never a fake "
                     "success.\n";
        return 2;
    }
    std::string file = argv[2], out_dir;
    ExtractOptions options;
    for (int i = 3; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--out" && i + 1 < argc) out_dir = argv[++i];
        else if (arg == "--force") options.force = true;
        else {
            std::cout << "Unknown option: " << arg << "\n";
            return 2;
        }
    }
    std::ifstream in(file, std::ios::binary);
    if (!in) {
        std::cout << file << ": cannot read this file\n";
        return 1;
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
    if (out_dir.empty()) {
        // Clearly named folder next to the installer.
        fs::path src(file);
        fs::path parent = src.parent_path();
        out_dir = (parent / (src.stem().string() + "-extracted")).string();
    }
    auto result = extract_installer(bytes, file, out_dir, options);
    std::cout << file << "\n"
              << "  kind: " << result.kind << " (" << bytes.size()
              << " bytes)\n";
    for (const auto& name : result.extracted_files)
        std::cout << "  extracted: " << name << "\n";
    std::cout << "  " << result.explanation << "\n";
    return result.ok ? 0 : 1;
}

static int cmd_service_shim(int argc, char** argv) {
    std::string mode = argc > 2 ? argv[2] : "--list";
    if (mode == "--list") {
        std::cout << "Licence services Longene-ng knows how to host:\n";
        for (const auto& profile : known_service_profiles())
            std::cout << "  " << profile.name << " (" << profile.service
                      << (profile.tcp_port
                              ? ", TCP " + std::to_string(profile.tcp_port)
                              : "")
                      << ")\n    " << profile.note << "\n";
        std::cout << "The shim provides the endpoint + supervision; the "
                     "vendor service\nitself still answers, with the real "
                     "dongle present (docs/SERVICE_SHIM.md).\n"
                  << "Try it: longenectl service-shim --selftest\n";
        return 0;
    }
    if (mode == "--selftest") {
        SoftwareDongle dongle;
        dongle.plug_in();
        ServiceShim shim(
            {"Synthetic License Service", "synthsvc", 0, "self-test"},
            [&](const std::vector<uint8_t>& request) {
                std::string text(request.begin(), request.end());
                if (text != "SERIAL")
                    return std::vector<uint8_t>{'E', 'R', 'R'};
                ipc::Message open{ipc::MessageType::OpenDevice, 1, 0, {}};
                std::string name = R"(\\.\SyntheticDongle)";
                open.payload.assign(name.begin(), name.end());
                dongle.handle(open);
                ipc::Message ioctl{ipc::MessageType::Ioctl, 2,
                                   synthetic::kIoctlGetSerial, {}};
                return dongle.handle(ioctl).payload;
            });
        std::string error = shim.start(0);
        if (!error.empty()) {
            std::cout << "Service shim self-test FAILED: " << error << "\n";
            return 1;
        }
        int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(shim.port());
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bool ok = fd >= 0 &&
                  ::connect(fd, reinterpret_cast<sockaddr*>(&addr),
                            sizeof(addr)) == 0;
        std::string reply;
        if (ok) {
            const char request[] = "SERIAL";
            ok = ::send(fd, request, sizeof(request) - 1, 0) > 0;
            ::shutdown(fd, SHUT_WR);
            char buffer[256];
            ssize_t n;
            while ((n = ::recv(fd, buffer, sizeof(buffer), 0)) > 0)
                reply.append(buffer, static_cast<size_t>(n));
            ::close(fd);
        }
        shim.stop();
        if (!ok || reply != dongle.serial()) {
            std::cout << "Service shim self-test FAILED\n";
            return 1;
        }
        std::cout << "Service shim works end to end, no hardware needed:\n"
                  << "  synthetic licence service on 127.0.0.1:"
                  << shim.port() << "\n"
                  << "  client asked SERIAL, dongle answered " << reply
                  << "\n"
                  << "Real Sentinel/CodeMeter services plug in as the "
                     "handler;\nthe shim never invents licence answers.\n";
        return 0;
    }
    if (mode == "--proxy" && argc >= 5) {
        uint16_t listen_port = static_cast<uint16_t>(std::stoi(argv[3]));
        std::string target = argv[4];
        size_t colon = target.find(':');
        if (colon == std::string::npos) {
            std::cout << "Usage: longenectl service-shim --proxy <listen_port> <host:port>\n";
            return 2;
        }
        std::string host = target.substr(0, colon);
        uint16_t target_port = static_cast<uint16_t>(std::stoi(target.substr(colon + 1)));
        ServiceProfile prof{"TCP Licence Service Proxy", "proxy", listen_port,
                            "Forwarding 127.0.0.1:" + std::to_string(listen_port) +
                                " -> " + host + ":" + std::to_string(target_port)};
        auto shim = ServiceShim::tcp_proxy(prof, host, target_port);
        std::string err = shim->start(listen_port);
        if (!err.empty()) {
            std::cout << "Service proxy failed: " << err << "\n";
            return 1;
        }
        std::cout << "Service proxy listening on 127.0.0.1:" << shim->port()
                  << " -> " << host << ":" << target_port
                  << " (persistent TCP sessions; Ctrl-C to stop)\n" << std::flush;
        for (;;) ::pause();
    }
    if (mode == "--run-wine" && argc >= 4) {
        std::string wine_bin = find_wine_binary();
        if (wine_bin.empty()) {
            std::cout << "Wine is not installed; run 'longenectl install-wine' (or '--portable') first.\n";
            return 1;
        }
        std::string exe = argv[3];
        uint16_t probe_port = 0;
        std::vector<std::string> cmd = {wine_bin, exe};
        for (int i = 4; i < argc; ++i) {
            if (std::string(argv[i]) == "--port" && i + 1 < argc) {
                probe_port = static_cast<uint16_t>(std::stoi(argv[++i]));
            } else {
                cmd.push_back(argv[i]);
            }
        }
        ServiceProfile prof{"Wine Licence Service", fs::path(exe).filename().string(),
                            probe_port, "Supervised under Wine"};
        WineServiceSupervisor sup(prof, cmd);
        std::string err = sup.start();
        if (!err.empty()) {
            std::cout << "Could not start service: " << err << "\n";
            return 1;
        }
        std::cout << "Started " << prof.service << " under Wine (pid " << sup.pid() << ")";
        if (probe_port) {
            bool up = false;
            for (int i = 0; i < 30; ++i) {
                if (tcp_port_ready("127.0.0.1", probe_port, 100)) { up = true; break; }
                ::usleep(100000);
            }
            std::cout << (up ? " -- TCP port " + std::to_string(probe_port) + " is listening"
                             : " -- TCP port " + std::to_string(probe_port) + " not yet open");
        }
        std::cout << "\nSupervising (Ctrl-C to stop)...\n" << std::flush;
        while (sup.poll_and_supervise(3)) ::usleep(250000);
        std::cout << "Service exited after " << sup.restarts() << " restart(s).\n";
        return 1;
    }
    std::cout << "Usage: longenectl service-shim [--list|--selftest|"
                 "--proxy <listen_port> <host:port>|"
                 "--run-wine <service.exe> [--port <p>]]\n";
    return 2;
}


static int cmd_com_ports() {
    const char* home = std::getenv("LONGENE_HOME");
    std::filesystem::path map_file =
        home ? std::filesystem::path(home) / "com-ports.txt"
             : std::filesystem::path(std::getenv("HOME") ? std::getenv("HOME")
                                                         : ".") /
                   ".config" / "longene-ng" / "com-ports.txt";
    ComPortMap map(map_file);
    auto devices = enumerate_serial();
    if (devices.empty()) {
        std::cout << "No USB serial adapters plugged in. When you plug "
                     "one in,\nit gets a stable COM name here (same "
                     "adapter, same COM number,\nevery time).\n";
        if (!map.assignments().empty()) {
            std::cout << "Remembered:\n";
            for (const auto& [identity, number] : map.assignments())
                std::cout << "  COM" << number << "  " << identity << "\n";
        }
        return 0;
    }
    for (const auto& device : devices)
        std::cout << map.com_name(device) << "  /dev/" << device.tty
                  << "  " << device.identity << "\n";
    return 0;
}


static int cmd_bottle(int argc, char** argv) {
    BottleManager mgr;
    std::string sub = argc >= 3 ? argv[2] : "list";
    if (sub == "recipes") {
        auto recs = builtin_app_recipes();
        std::cout << "PlugWine Curated App Recipes (" << recs.size() << "):\n";
        for (const auto& r : recs) {
            std::cout << "  " << r.id << "  [" << r.category << ", " << r.arch
                      << ", " << r.windows_version << "]\n"
                      << "    " << r.name << "\n"
                      << "    " << r.description << "\n    components: ";
            for (size_t i = 0; i < r.components.size(); ++i)
                std::cout << (i ? ", " : "") << r.components[i];
            std::cout << "\n";
        }
        return 0;
    }
    if (sub == "list") {
        auto list = mgr.list();
        if (list.empty()) {
            std::cout << "No app bottles created yet.\n"
                      << "Try: plugwine bottle recipes\n"
                      << "     plugwine bottle create \"Quicken\" --recipe finance-quicken\n";
            return 0;
        }
        std::cout << "PlugWine App Bottles (" << list.size() << "):\n";
        for (const auto& b : list) {
            std::cout << "  " << b.id << "  \"" << b.name << "\"  ["
                      << b.arch << ", " << b.windows_version
                      << (b.recipe_id.empty() ? "" : ", recipe=" + b.recipe_id)
                      << (b.webview2_fix ? ", WebView2-fix" : "") << "]\n"
                      << "    prefix: " << b.prefix_path.string() << "\n";
        }
        return 0;
    }
    if (sub == "create" && argc >= 4) {
        std::string name = argv[3], recipe, arch, winver;
        bool dry = false;
        for (int i = 4; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--recipe" && i + 1 < argc) recipe = argv[++i];
            else if (a == "--arch" && i + 1 < argc) arch = argv[++i];
            else if (a == "--winver" && i + 1 < argc) winver = argv[++i];
            else if (a == "--dry-run") dry = true;
        }
        auto b = mgr.create(name, recipe, arch, winver, dry);
        std::cout << (dry ? "[dry-run] Would create" : "Created")
                  << " bottle '" << b.name << "' (id=" << b.id
                  << ", arch=" << b.arch << ", winver=" << b.windows_version << ")\n"
                  << "  prefix: " << b.prefix_path.string() << "\n"
                  << "  run apps in it: plugwine run --bottle " << b.id << " <App.exe>\n";
        return 0;
    }
    if (sub == "install" && argc >= 5) {
        std::string bid = argv[3], comp = argv[4];
        bool dry = false;
        for (int i = 5; i < argc; ++i)
            if (std::string(argv[i]) == "--dry-run") dry = true;
        auto res = mgr.install_component(bid, comp, dry, [](const std::string& l) {
            std::cout << "  " << l << "\n" << std::flush;
        });
        std::cout << res.message << "\n";
        return res.ok ? 0 : 1;
    }
    if (sub == "remove" && argc >= 4) {
        bool del_files = argc >= 5 && std::string(argv[4]) == "--delete-files";
        bool ok = mgr.remove(argv[3], del_files);
        std::cout << (ok ? "Removed bottle.\n" : "Bottle not found.\n");
        return ok ? 0 : 1;
    }
    std::cout << "Usage: longenectl bottle list|recipes\n"
              << "       longenectl bottle create <name> [--recipe <id>] [--arch win64|win32] [--winver win10|win11|win7]\n"
              << "       longenectl bottle install <bottle-id> <vcrun2022|dotnet48|dotnet8|corefonts|dxvk|webview2-fixed|wineasio> [--dry-run]\n"
              << "       longenectl bottle remove <bottle-id> [--delete-files]\n";
    return 2;
}

static int cmd_webview2(int argc, char** argv) {
    std::string sub = argc >= 3 ? argv[2] : "status";
    std::string prefix, cab;
    bool dry = false;
    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--prefix" && i + 1 < argc) prefix = argv[++i];
        else if (a == "--cab" && i + 1 < argc) cab = argv[++i];
        else if (a == "--dry-run") dry = true;
    }
    if (sub == "status") {
        auto st = inspect_webview2_status(prefix);
        std::cout << "WebView2 Wine Compatibility Status\n"
                  << "  prefix:        " << st.wine_prefix.string() << "\n"
                  << "  sandbox fix:   " << (st.reg_workaround_present ? "active" : "not applied") << "\n"
                  << "  fixed runtime: " << (st.fixed_runtime_present ? st.fixed_runtime_dir.string() : "not unpacked") << "\n"
                  << "  summary:       " << st.summary << "\n";
        if (!st.next_step.empty()) std::cout << "  next:          " << st.next_step << "\n";
        return 0;
    }
    if (sub == "setup") {
        auto res = configure_webview2_for_prefix(prefix, cab, dry, [](const std::string& l) {
            std::cout << "  " << l << "\n" << std::flush;
        });
        std::cout << res.message << "\n";
        return res.ok ? 0 : 1;
    }
    std::cout << "Usage: longenectl webview2 status [--prefix <dir>]\n"
              << "       longenectl webview2 setup [--prefix <dir>] [--cab <WebView2Fixed.cab>] [--dry-run]\n";
    return 2;
}

static int cmd_msix(int argc, char** argv) {
    if (argc < 4) {
        std::cout << "Usage: longenectl msix inspect <file.msix|.appx>\n"
                  << "       longenectl msix unpack <file.msix|.appx> [--out <dir>] [--save] [--prefix <dir>]\n";
        return 2;
    }
    std::string sub = argv[2];
    fs::path file = argv[3];
    if (sub == "inspect") {
        std::ifstream in(file, std::ios::binary);
        if (!in) { std::cout << "Could not open " << file.string() << "\n"; return 1; }
        std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), {});
        auto info = inspect_msix_bytes(bytes, file.filename().string());
        if (!info.ok) { std::cout << info.error << "\n"; return 1; }
        std::cout << "MSIX / AppX Package: " << info.display_name << "\n"
                  << "  identity:     " << info.identity_name << "\n"
                  << "  version:      " << info.version << "\n"
                  << "  architecture: " << info.architecture << "\n"
                  << "  publisher:    " << info.publisher_display_name << "\n"
                  << "  vfs/registry: " << (info.has_vfs ? "VFS " : "")
                  << (info.has_registry_dat ? "Registry.dat" : (info.has_vfs ? "" : "none")) << "\n";
        for (const auto& a : info.applications) {
            std::cout << "  app:          " << a.id << " -> " << a.executable;
            if (!a.parameters.empty()) std::cout << " " << a.parameters;
            std::cout << "\n";
        }
        return 0;
    }
    if (sub == "unpack") {
        std::string out_dir, prefix;
        bool save = false;
        for (int i = 4; i < argc; ++i) {
            std::string a = argv[i];
            if (a == "--out" && i + 1 < argc) out_dir = argv[++i];
            else if (a == "--prefix" && i + 1 < argc) prefix = argv[++i];
            else if (a == "--save") save = true;
        }
        auto res = unpack_msix_file(file, out_dir, save, prefix);
        std::cout << res.message << "\n";
        for (const auto& e : res.exe_paths)
            std::cout << "  executable: " << e.string() << "\n";
        if (!res.registry_reg_file.empty())
            std::cout << "  registry:   " << res.registry_reg_file.string()
                      << " (" << res.registry_values_exported << " values)\n";
        return res.ok ? 0 : 1;
    }
    std::cout << "Unknown msix subcommand: " << sub << "\n";
    return 2;
}

static int cmd_subsystems(int argc, char** argv) {
    std::string sub = argc > 2 ? argv[2] : "list";
    if (sub == "list" || sub == "status") {
        auto items = list_subsystems();
        std::cout << "PlugWine Windows Subsystem Translation Layers (PLUGWINE_SUBSYS="
                  << build_plugwine_subsys_env() << "):\n";
        for (const auto& s : items) {
            std::cout << "  [" << (s.enabled ? "ON " : "OFF") << "] " << s.id
                      << " — " << s.name << " (" << s.layer << ")\n"
                      << "        Unblocks: " << s.unblocks << "\n";
        }
        return 0;
    }
    if ((sub == "enable" || sub == "disable") && argc >= 4) {
        bool en = (sub == "enable");
        if (!set_subsystem_enabled(argv[3], en)) {
            std::cout << "Unknown subsystem id: " << argv[3]
                      << " (valid: winrt, shell, dwm, gdi, appmodel, wts, webview2, hardware, all)\n";
            return 1;
        }
        std::cout << (en ? "Enabled" : "Disabled") << " subsystem translator '" << argv[3]
                  << "' (PLUGWINE_SUBSYS=" << build_plugwine_subsys_env() << ").\n";
        return 0;
    }
    if (sub == "audit" && argc >= 4) {
        auto rep = audit_subsystems_for_pe(argv[3]);
        std::cout << rep.summary << "\n";
        if (!rep.matched_dlls.empty()) {
            std::cout << "  Matched PE import DLLs: ";
            for (size_t i = 0; i < rep.matched_dlls.size(); ++i) {
                if (i) std::cout << ", ";
                std::cout << rep.matched_dlls[i];
            }
            std::cout << "\n";
        }
        return rep.ok ? 0 : 1;
    }
    std::cout << "Usage: longenectl subsystems list\n"
              << "       longenectl subsystems enable|disable <winrt|shell|dwm|gdi|appmodel|wts|webview2|hardware|all>\n"
              << "       longenectl subsystems audit <app.exe>\n";
    return 2;
}

static int cmd_vm(int argc, char** argv) {
    std::string mode = argc > 2 ? argv[2] : "check";
    if (mode == "check") {
        auto r = inspect_vm_host_readiness();
        std::cout << "Tier 4 Seamless Micro-VM Host Check:\n"
                  << "  KVM (/dev/kvm):     " << (r.kvm_ok ? "OK" : "missing") << "\n"
                  << "  QEMU (x86_64):      " << (r.qemu_ok ? "OK" : "missing") << "\n"
                  << "  qemu-img:           " << (r.qemu_img_ok ? "OK" : "missing") << "\n"
                  << "  UEFI (OVMF):        " << (r.ovmf_ok ? r.ovmf_code_path : "not found (BIOS fallback)") << "\n"
                  << "  TPM 2.0 (swtpm):    " << (r.swtpm_ok ? "OK" : "optional (needed for Windows 11)") << "\n"
                  << "  FreeRDP RemoteApp:  " << (r.freerdp_ok ? r.freerdp_bin : "missing") << "\n"
                  << "  summary:            " << r.summary << "\n";
        if (!r.install_hint.empty()) std::cout << "  install:            " << r.install_hint << "\n";
        return 0;
    }
    if (mode == "quickstart") {
        VmQuickstartConfig cfg;
        bool dry = false;
        for (int i = 3; i < argc; ++i) {
            std::string k = argv[i];
            if (k == "--disk" && i + 1 < argc) cfg.disk = argv[++i];
            else if (k == "--iso" && i + 1 < argc) cfg.iso = argv[++i];
            else if (k == "--virtio-iso" && i + 1 < argc) cfg.virtio_iso = argv[++i];
            else if (k == "--size-gb" && i + 1 < argc) cfg.disk_gb = std::stoi(argv[++i]);
            else if (k == "--ram-mb" && i + 1 < argc) cfg.memory_mb = std::stoi(argv[++i]);
            else if (k == "--cpus" && i + 1 < argc) cfg.cpus = std::stoi(argv[++i]);
            else if (k == "--rdp-port" && i + 1 < argc) cfg.rdp_port = static_cast<uint16_t>(std::stoi(argv[++i]));
            else if (k == "--usb" && i + 1 < argc) {
                std::string vp = argv[++i];
                size_t col = vp.find(':');
                if (col != std::string::npos) {
                    cfg.usb_vid = static_cast<uint16_t>(std::stoul(vp.substr(0, col), nullptr, 16));
                    cfg.usb_pid = static_cast<uint16_t>(std::stoul(vp.substr(col + 1), nullptr, 16));
                }
            }
            else if (k == "--headless") cfg.headless = true;
            else if (k == "--dry-run") dry = true;
        }
        auto res = run_vm_quickstart(cfg, dry);
        std::cout << res.message << "\n";
        return res.ok ? 0 : 1;
    }
    if (mode == "launch-app") {
        std::string app, host = "127.0.0.1", user = "PlugWine";
        int port = 3389;
        bool dry = false;
        for (int i = 3; i < argc; ++i) {
            std::string k = argv[i];
            if (k == "--app" && i + 1 < argc) app = argv[++i];
            else if (k == "--host" && i + 1 < argc) host = argv[++i];
            else if (k == "--port" && i + 1 < argc) port = std::stoi(argv[++i]);
            else if (k == "--user" && i + 1 < argc) user = argv[++i];
            else if (k == "--dry-run") dry = true;
        }
        auto res = launch_remoteapp(app, host, port, user, dry);
        std::cout << res.message << "\n";
        return res.ok ? 0 : 1;
    }
    if (mode == "rdp") {
        std::string app, host = "127.0.0.1", user = "Longene", out_file;
        int port = 3389;
        for (int i = 3; i + 1 < argc; i += 2) {
            std::string key = argv[i], value = argv[i + 1];
            if (key == "--app") app = value;
            else if (key == "--host") host = value;
            else if (key == "--port") port = std::stoi(value);
            else if (key == "--user") user = value;
            else if (key == "--out") out_file = value;
        }
        if (app.empty()) {
            std::cout << "Usage: longenectl vm rdp --app '<C:\\Path\\App.exe>' "
                         "[--host 127.0.0.1] [--port 3389] [--user Longene] "
                         "[--out <file.rdp>]\n";
            return 2;
        }
        auto rp = plan_remoteapp(app, host, port, user);
        if (!rp.problem.empty()) {
            std::cout << rp.problem << "\n";
            return 1;
        }
        std::cout << "Tier 4 RemoteApp plan:\n";
        for (size_t i = 0; i < rp.steps.size(); ++i)
            std::cout << "  " << (i + 1) << ". " << rp.steps[i] << "\n";
        std::cout << "FreeRDP command: ";
        for (const auto& arg : rp.command) std::cout << arg << " ";
        std::cout << "\n";
        if (!out_file.empty()) {
            std::ofstream out(out_file, std::ios::binary);
            if (!out) {
                std::cout << "Could not write " << out_file << "\n";
                return 1;
            }
            out << rp.rdp_file;
            std::cout << "Wrote RemoteApp profile to " << out_file << "\n";
        } else {
            std::cout << "\n--- .rdp profile ---\n" << rp.rdp_file;
        }
        return 0;
    }
    std::string iso, disk;
    int disk_gb = 32;
    for (int i = 3; i + 1 < argc; i += 2) {
        std::string key = argv[i], value = argv[i + 1];
        if (key == "--iso") iso = value;
        else if (key == "--disk") disk = value;
        else if (key == "--size-gb") disk_gb = std::stoi(value);
    }
    if (iso.empty() || disk.empty()) {
        std::cout << "Usage: longenectl vm plan|create --iso <windows.iso> "
                     "--disk <disk.qcow2> [--size-gb 32]\n"
                     "       longenectl vm rdp --app '<C:\\Path\\App.exe>' "
                     "[--host 127.0.0.1] [--port 3389] [--out <file.rdp>]\n"
                     "Tier 4 uses your own licensed Windows ISO; "
                     "Longene-ng never\ndownloads or activates Windows.\n";
        return 2;
    }
    auto plan = plan_vm_provision(iso, disk, disk_gb);
    if (!plan.problem.empty()) {
        std::cout << plan.problem << "\n";
        return 1;
    }
    std::cout << "Tier 4 micro-VM plan:\n";
    for (size_t i = 0; i < plan.steps.size(); ++i)
        std::cout << "  " << (i + 1) << ". " << plan.steps[i] << "\n";
    auto show = [](const std::vector<std::string>& argv) {
        for (const auto& arg : argv) std::cout << arg << " ";
        std::cout << "\n";
    };
    std::cout << "Disk command: ";
    show(plan.create_disk_command);
    std::cout << "Install command: ";
    show(plan.install_command);
    if (mode == "plan") {
        std::cout << "Dry run only. Run 'longenectl vm create ...' to "
                     "make the disk\nand autounattend.xml.\n";
        return 0;
    }
    if (mode == "create") {
        std::string error = create_vm_disk(plan);
        if (!error.empty()) {
            std::cout << error << "\n";
            return 1;
        }
        error = write_autounattend(plan);
        if (!error.empty()) {
            std::cout << error << "\n";
            return 1;
        }
        std::cout << "Disk and autounattend.xml created. Next: run the "
                     "install\ncommand above once to install Windows.\n";
        return 0;
    }
    std::cout << "Unknown vm mode: " << mode << "\n";
    return 2;
}

static int cmd_plan() {
    DriverStore store(default_store_path());
    auto installed = store.list();
    Policy policy = Policy::load(Policy::default_path());
    auto devices = enumerate_usb_sysfs();
    if (devices.empty()) {
        std::cout << "No USB devices found. Plug your device in and try again.\n";
        return 0;
    }
    std::cout << "Plan for each plugged-in device:\n";
    for (const auto& d : devices) {
        char id[16];
        std::snprintf(id, sizeof(id), "%04x:%04x", d.vendor_id, d.product_id);
        std::string name = d.product.empty() ? "(unnamed device)" : d.product;
        DevicePlan plan = plan_for_device(d, installed, policy, &store);
        std::cout << "  " << id << "  " << name << "\n"
                  << "      " << plan.explanation << "\n";
    }
    return 0;
}

static int cmd_install(const std::string& dir, bool force) {
    DriverStore store(default_store_path());
    auto result = store.install(dir, force);
    std::cout << result.message << "\n";
    if (result.ok && result.driver) {
        const auto& d = *result.driver;
        for (const auto& model : d.info.models) {
            std::cout << "  supports: " << model.description;
            for (const auto& hwid : model.hardware_ids)
                std::cout << "  [" << hwid << "]";
            std::cout << "\n";
        }
        for (const auto& warning : d.info.warnings)
            std::cout << "  note: " << warning << "\n";
        std::cout << "  stored safely with file fingerprints (hash pinning) in:\n"
                  << "  " << store.root().string() << "\n";
    }
    return result.ok ? 0 : 1;
}

static int cmd_drivers() {
    DriverStore store(default_store_path());
    auto drivers = store.list();
    if (drivers.empty()) {
        std::cout << "No drivers installed yet.\n"
                  << "Install one with:  longenectl install <vendor driver folder>\n";
        return 0;
    }
    std::cout << "Installed drivers (" << drivers.size() << "):\n";
    for (const auto& d : drivers) {
        std::string problem;
        bool ok = store.verify(d, problem);
        std::cout << "  " << d.info.provider << " " << d.info.driver_version
                  << "  [" << d.id << "]"
                  << (ok ? "" : "  WARNING: " + problem) << "\n";
        for (const auto& model : d.info.models)
            std::cout << "      supports: " << model.description << "\n";
    }
    return 0;
}

int main(int argc, char** argv) {
    if (argc < 2) return cmd_start();  // beginners first: no bare error
    std::string cmd = argv[1];
    if (cmd == "--help" || cmd == "-h") { usage(); return 0; }
    if (cmd == "--version") { std::cout << "longenectl " << kVersion << "\n"; return 0; }
    if (cmd == "start" || cmd == "setup") return cmd_start();
    if (cmd == "gui" || cmd == "ui") {
        GuiOptions opts;
        for (int i = 2; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--port" && i + 1 < argc)
                opts.port = static_cast<uint16_t>(std::stoi(argv[++i]));
            else if (arg == "--no-browser")
                opts.open_browser = false;
        }
        return run_gui_server(opts);
    }
    if (cmd == "install-wine") return cmd_install_wine(argc, argv);
    if (cmd == "fix-usb") return cmd_fix_usb(argc, argv);
    if (cmd == "install-pcscd") return cmd_install_pcscd(argc, argv);
    if (cmd == "bottle" || cmd == "bottles") return cmd_bottle(argc, argv);
    if (cmd == "subsystems" || cmd == "subsystem") return cmd_subsystems(argc, argv);
    if (cmd == "webview2") return cmd_webview2(argc, argv);
    if (cmd == "msix") return cmd_msix(argc, argv);
    if (cmd == "apps") return cmd_apps(argc, argv);
    if (cmd == "discover") return cmd_discover(argc, argv);
    if (cmd == "share") return cmd_share(argc, argv);
    if (cmd == "connect") return cmd_connect(argc, argv);
    if (cmd == "hw-probe") return cmd_hw_probe();
    if (cmd == "trace") return cmd_trace(argc, argv);
    if (cmd == "demo") return cmd_demo();
    if (cmd == "software-dongle") return cmd_software_dongle(argc, argv);
    if (cmd == "probe") return cmd_probe();
    if (cmd == "pci-probe") return cmd_pci_probe();
    if (cmd == "doctor") return cmd_doctor();
    if (cmd == "drivers") return cmd_drivers();
    if (cmd == "plan") return cmd_plan();
    if (cmd == "check-installer") return cmd_check_installer(argc, argv);
    if (cmd == "extract-installer") return cmd_extract_installer(argc, argv);
    if (cmd == "service-shim") return cmd_service_shim(argc, argv);
    if (cmd == "com-ports") return cmd_com_ports();
    if (cmd == "vm") return cmd_vm(argc, argv);
    if (cmd == "install") {
        bool force = argc >= 4 && std::string(argv[argc - 1]) == "--force";
        if (argc >= 3) return cmd_install(argv[2], force);
        std::cout << "Usage: longenectl install <vendor driver folder> [--force]\n";
        return 2;
    }
    if (cmd == "run") {
        bool bridge_dlls = false;
        std::string wine_prefix;
        std::string wine_arch;
        int exe_idx = 2;
        while (exe_idx < argc) {
            std::string a = argv[exe_idx];
            if (a == "--bridge-dlls") {
                bridge_dlls = true;
                ++exe_idx;
            } else if (a == "--prefix" && exe_idx + 1 < argc) {
                wine_prefix = argv[exe_idx + 1];
                exe_idx += 2;
            } else if (a == "--bottle" && exe_idx + 1 < argc) {
                BottleManager bmgr;
                auto found = bmgr.find(argv[exe_idx + 1]);
                if (!found) {
                    std::cout << "Bottle not found: " << argv[exe_idx + 1] << "\n";
                    return 1;
                }
                wine_prefix = found->prefix_path.string();
                wine_arch = found->arch;
                if (found->bridge_dlls) bridge_dlls = true;
                exe_idx += 2;
            } else if (a == "--") {
                ++exe_idx;
                break;
            } else {
                break;
            }
        }
        if (exe_idx >= argc) {
            std::cout << "Usage: longenectl run [--bridge-dlls] [--bottle <id>] [--prefix <dir>] <program.exe> [args...]\n";
            return 2;
        }
        std::string wine_bin = find_wine_binary();
        if (wine_bin.empty()) {
            if (::isatty(STDIN_FILENO)) {
                std::cout << "Wine is not installed yet. Download/install Wine right now? [Y/n] "
                          << std::flush;
                std::string ans;
                std::getline(std::cin, ans);
                if (ans.empty() || ans[0] == 'y' || ans[0] == 'Y') {
                    auto res = install_wine_auto(false, [](const std::string& line) {
                        std::cout << "  " << line << "\n" << std::flush;
                    });
                    std::cout << res.message << "\n";
                    if (res.ok) wine_bin = res.wine_path;
                }
            }
            if (wine_bin.empty()) {
                std::cout << "Wine is not installed, so Windows programs cannot run yet.\n"
                          << "Install it inline with:\n"
                          << "  plugwine install-wine              (uses your package manager or portable fallback)\n"
                          << "  plugwine install-wine --portable   (downloads portable Wine, no password needed)\n"
                          << "or click 'Install Wine Now' inside 'plugwine'.\n";
                return 1;
            }
        }
        std::cout << "Device plan before launch:\n";
        cmd_plan();

        auto quote = [](const std::string& s) {
            std::string q = "'";
            for (char c : s) q += (c == '\'') ? "'\\''" : std::string(1, c);
            q += "'";
            return q;
        };

        // Locate sibling Wine shim DLL + launcher next to longenectl.
        // Auto-select 64-bit (PE32+) vs 32-bit (PE32) shim matching target .exe.
        fs::path self_dir;
        std::error_code ec;
        if (fs::path self = fs::read_symlink("/proc/self/exe", ec); !ec)
            self_dir = self.parent_path();
        bool target_is_x64 = true;
        {
            std::ifstream tf(argv[exe_idx], std::ios::binary);
            if (tf) {
                std::vector<uint8_t> head(4096);
                tf.read(reinterpret_cast<char*>(head.data()),
                        static_cast<std::streamsize>(head.size()));
                head.resize(static_cast<size_t>(tf.gcount()));
                auto pe = parse_pe(head);
                if (pe.ok && !pe.info.is_pe32_plus) target_is_x64 = false;
            }
        }
        fs::path dll_path =
            self_dir / (target_is_x64 ? "longene_wine.dll" : "longene_wine32.dll");
        fs::path launcher_path =
            self_dir / (target_is_x64 ? "longene_launcher.exe" : "longene_launcher32.exe");
        bool have_shim = fs::exists(dll_path, ec) && fs::exists(launcher_path, ec);
        if (!target_is_x64 && !have_shim)
            std::cout << "Note: 32-bit Windows executable detected (32-bit shim not found); launching directly under Wine.\n";

        // Optional WinUSB / HID / SetupAPI / WinSCard Wine override staging.
        // WinUSB & HID override cleanly via WINEDLLOVERRIDES; SetupAPI &
        // WinSCard are hooked strictly inside the target Windows app by
        // longene_wine.dll so Wine's own wineboot/services stay clean.
        fs::path shim_stage_dir;
        std::string extra_overrides;
        std::string setupapi_win_path;
        std::string winscard_win_path;
        if (bridge_dlls) {
            shim_stage_dir = fs::temp_directory_path() /
                             ("plugwine-shims-" + std::to_string(::getpid()));
            fs::remove_all(shim_stage_dir, ec);
            fs::create_directories(shim_stage_dir, ec);
            struct ShimMap { const char* win_name; const char* src64; const char* src32; };
            const ShimMap maps[] = {
                {"winusb.dll", "winusb_longene.dll", "winusb_longene32.dll"},
                {"hid.dll", "hid_longene.dll", "hid_longene32.dll"},
            };
            std::vector<std::string> staged;
            for (const auto& m : maps) {
                fs::path src = self_dir / (target_is_x64 ? m.src64 : m.src32);
                if (fs::exists(src, ec)) {
                    fs::create_symlink(src, shim_stage_dir / m.win_name, ec);
                    if (!ec) {
                        std::string stem = fs::path(m.win_name).stem().string();
                        staged.push_back(stem);
                    }
                }
            }
            if (!staged.empty()) {
                for (size_t i = 0; i < staged.size(); ++i) {
                    if (i) extra_overrides += ",";
                    extra_overrides += staged[i];
                }
                extra_overrides += "=n,b";
            }
            fs::path setup_src =
                self_dir / (target_is_x64 ? "setupapi_longene.dll" : "setupapi_longene32.dll");
            if (fs::exists(setup_src, ec)) {
                setupapi_win_path = "Z:" + setup_src.string();
                for (char& ch : setupapi_win_path) if (ch == '/') ch = '\\';
            }
            fs::path scard_src =
                self_dir / (target_is_x64 ? "winscard_longene.dll" : "winscard_longene32.dll");
            if (fs::exists(scard_src, ec)) {
                winscard_win_path = "Z:" + scard_src.string();
                for (char& ch : winscard_win_path) if (ch == '/') ch = '\\';
            }
        }

        // Start a localhost-only TCP -> Unix-socket bridge while Wine runs so
        // longene_wine.dll / setupapi_longene.dll / winscard_longene.dll reach longened.
        fs::path broker_sock = default_broker_socket();
        int tcp_listener = -1;
        uint16_t tcp_port = 0;
        std::atomic<bool> bridge_stop{false};
        std::thread bridge_thread;
        if (have_shim || !extra_overrides.empty() || !setupapi_win_path.empty() ||
            !winscard_win_path.empty()) {
            tcp_listener = ::socket(AF_INET, SOCK_STREAM, 0);
            if (tcp_listener >= 0) {
                int yes = 1;
                ::setsockopt(tcp_listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
                sockaddr_in addr{};
                addr.sin_family = AF_INET;
                addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                addr.sin_port = 0;
                if (::bind(tcp_listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
                    ::listen(tcp_listener, 8) == 0) {
                    sockaddr_in bound{};
                    socklen_t blen = sizeof(bound);
                    ::getsockname(tcp_listener, reinterpret_cast<sockaddr*>(&bound), &blen);
                    tcp_port = ntohs(bound.sin_port);
                    bridge_thread = std::thread([tcp_listener, broker_sock, &bridge_stop]() {
                        while (!bridge_stop.load()) {
                            int cfd = ::accept(tcp_listener, nullptr, nullptr);
                            if (cfd < 0) break;
                            std::thread([cfd, broker_sock]() {
                                int ufd = ::socket(AF_UNIX, SOCK_STREAM, 0);
                                sockaddr_un uaddr{};
                                uaddr.sun_family = AF_UNIX;
                                std::strncpy(uaddr.sun_path, broker_sock.c_str(),
                                             sizeof(uaddr.sun_path) - 1);
                                if (ufd < 0 ||
                                    ::connect(ufd, reinterpret_cast<sockaddr*>(&uaddr),
                                              sizeof(uaddr)) != 0) {
                                    if (ufd >= 0) ::close(ufd);
                                    ::close(cfd);
                                    return;
                                }
                                struct pollfd pfds[2] = {
                                    {cfd, POLLIN, 0},
                                    {ufd, POLLIN, 0},
                                };
                                uint8_t buf[8192];
                                for (;;) {
                                    int r = ::poll(pfds, 2, 1000);
                                    if (r < 0) break;
                                    if (r == 0) continue;
                                    if (pfds[0].revents & POLLIN) {
                                        ssize_t n = ::read(cfd, buf, sizeof(buf));
                                        if (n <= 0) break;
                                        ssize_t off = 0;
                                        while (off < n) {
                                            ssize_t w = ::write(ufd, buf + off, static_cast<size_t>(n - off));
                                            if (w <= 0) { n = -1; break; }
                                            off += w;
                                        }
                                        if (n <= 0) break;
                                    }
                                    if (pfds[1].revents & POLLIN) {
                                        ssize_t n = ::read(ufd, buf, sizeof(buf));
                                        if (n <= 0) break;
                                        ssize_t off = 0;
                                        while (off < n) {
                                            ssize_t w = ::write(cfd, buf + off, static_cast<size_t>(n - off));
                                            if (w <= 0) { n = -1; break; }
                                            off += w;
                                        }
                                        if (n <= 0) break;
                                    }
                                    if ((pfds[0].revents | pfds[1].revents) & (POLLHUP | POLLERR))
                                        break;
                                }
                                ::close(ufd);
                                ::close(cfd);
                            }).detach();
                        }
                    });
                } else {
                    ::close(tcp_listener);
                    tcp_listener = -1;
                }
            }
        }

        // Scope dcomp="" strictly to msedgewebview2.exe (AppDefaults) so host apps
        // that statically import dcomp.dll (e.g., Affinity Studio) keep builtin dcomp.
        ensure_webview2_appdefault_dcomp(wine_prefix);

        std::string command = "LONGENE_BROKER_SOCKET=" + quote(broker_sock.string());
        if (tcp_port > 0)
            command += " LONGENE_BROKER_TCP=127.0.0.1:" + std::to_string(tcp_port);
        if (!wine_prefix.empty())
            command += " WINEPREFIX=" + quote(wine_prefix);
        if (!wine_arch.empty())
            command += " WINEARCH=" + quote(wine_arch);
        for (const auto& [ek, ev] : webview2_launch_env(wine_prefix))
            command += " " + ek + "=" + quote(ev);
        if (!std::getenv("PLUGWINE_SUBSYS"))
            command += " PLUGWINE_SUBSYS=" + quote(build_plugwine_subsys_env());
        if (!setupapi_win_path.empty())
            command += " PLUGWINE_SETUPAPI_DLL=" + quote(setupapi_win_path);
        if (!winscard_win_path.empty())
            command += " PLUGWINE_WINSCARD_DLL=" + quote(winscard_win_path);
        std::string merged_overrides;
        if (const char* env_ov = std::getenv("WINEDLLOVERRIDES"); env_ov && *env_ov)
            merged_overrides = env_ov;
        auto append_ov = [&](const std::string& item) {
            if (item.empty()) return;
            if (!merged_overrides.empty()) merged_overrides += ";";
            merged_overrides += item;
        };
        std::vector<fs::path> extra_wp_dirs;
        if (!extra_overrides.empty()) {
            extra_wp_dirs.push_back(shim_stage_dir);
            append_ov(extra_overrides);
        }
        std::string existing_wp;
        if (const char* env_wp = std::getenv("WINEPATH"); env_wp && *env_wp)
            existing_wp = env_wp;
        std::string merged_wp =
            build_winepath_for_exe(fs::path(argv[exe_idx]), extra_wp_dirs, existing_wp);
        if (!merged_wp.empty())
            command += " WINEPATH=" + quote(merged_wp);
        if (!merged_overrides.empty())
            command += " WINEDLLOVERRIDES=" + quote(merged_overrides);
        command += " " + quote(wine_bin);
        if (have_shim && tcp_port > 0) {
            command += " " + quote(launcher_path.string()) + " " +
                       quote(dll_path.string());
            std::cout << "Launching under Wine with PlugWine device shim (127.0.0.1:"
                      << tcp_port << " -> " << broker_sock.string() << ")"
                      << (!extra_overrides.empty() ? " + " + extra_overrides : "")
                      << "...\n";
        } else {
            std::cout << "Launching under Wine...\n";
        }
        for (int i = exe_idx; i < argc; ++i) command += " " + quote(argv[i]);
        int rc = std::system(command.c_str());

        if (!shim_stage_dir.empty()) fs::remove_all(shim_stage_dir, ec);
        if (tcp_listener >= 0) {
            bridge_stop.store(true);
            ::shutdown(tcp_listener, SHUT_RDWR);
            ::close(tcp_listener);
            if (bridge_thread.joinable()) bridge_thread.join();
        }
        return rc == 0 ? 0 : 1;
    }
    usage();
    return 2;
}
