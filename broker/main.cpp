// longened -- device broker daemon. Watches USB devices come and
// go, plans each one in plain language, claims devices with an
// installed vendor driver, and serves the Wine-client IPC socket.
// --once just evaluates plugged-in devices and exits.
#include "longene/broker.hpp"
#include "longene/daemon.hpp"
#include "longene/software_dongle.hpp"
#include "longene/store.hpp"
#include "longene/usb.hpp"
#include "longene/version.hpp"
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <string>

using namespace longene;

static int run_once() {
    DriverStore store(default_store_path());
    auto installed = store.list();
    Policy policy = Policy::load(Policy::default_path());
    auto devices = enumerate_usb_sysfs();
    std::cout << "longened " << kVersion << ": " << devices.size()
              << " device(s), " << installed.size()
              << " installed driver(s)\n";
    ClaimManager claims;
    for (const auto& d : devices) {
        char id[16];
        std::snprintf(id, sizeof(id), "%04x:%04x", d.vendor_id, d.product_id);
        DevicePlan plan = plan_for_device(d, installed, policy, &store);
        std::cout << "  " << id << "  "
                  << (d.product.empty() ? "(unnamed device)" : d.product)
                  << "  [" << tier_name(plan.tier) << "]\n"
                  << "      " << plan.explanation << "\n";
        if (plan.action == PlanAction::UseInstalledDriver) {
            std::string held_by;
            auto key = ClaimManager::usb_key(
                d.vendor_id, d.product_id,
                d.serial.empty() ? d.sysfs_path : d.serial);
            auto claim = claims.claim(key, "longened", held_by);
            std::cout << "      claim: "
                      << (claim.valid ? "acquired (host start is the "
                                        "next step)"
                                      : "held by " + held_by)
                      << "\n";
        }
    }
    return 0;
}

static void usage() {
    std::cout
        << "longened " << kVersion << " (" << kCodename << ")\n"
        << "Device broker daemon: watches your dongle/devices, says\n"
        << "what will happen with each one, and answers your Windows\n"
        << "program when it asks for the device.\n"
        << "Usage: longened [--software-dongle] [--socket <path>]\n"
        << "                [--poll-ms <n>]   run the daemon (Ctrl-C stops)\n"
        << "       longened --once            check plugged-in devices now\n"
        << "       longened --version\n"
        << "No hardware handy? 'longened --software-dongle' plugs in\n"
        << "the pretend dongle so the whole path can be tried.\n";
}

int main(int argc, char** argv) {
    DaemonOptions options;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--version") {
            std::cout << "longened " << kVersion << "\n";
            return 0;
        }
        if (arg == "--help" || arg == "-h") {
            usage();
            return 0;
        }
        if (arg == "--once") return run_once();
        if (arg == "--software-dongle") {
            options.software_dongle = true;
        } else if (arg == "--socket" && i + 1 < argc) {
            options.socket_path = argv[++i];
        } else if (arg == "--poll-ms" && i + 1 < argc) {
            options.poll_ms = std::atoi(argv[++i]);
            if (options.poll_ms < 10) options.poll_ms = 10;
        } else {
            std::cerr << "longened: I don't know '" << arg << "'\n";
            usage();
            return 2;
        }
    }
    DriverStore store(default_store_path());
    auto installed = store.list();
    Policy policy = Policy::load(Policy::default_path());
    std::string error = run_daemon(
        options, installed, policy, &store,
        [](const std::string& line) {
            std::cout << line << "\n" << std::flush;
        });
    if (!error.empty()) {
        std::cerr << "longened: " << error << "\n";
        return 1;
    }
    return 0;
}
