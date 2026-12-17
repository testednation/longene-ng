// longened -- device broker. Policy + tier routing + device claiming
// live in liblongene (broker.cpp); this is the daemon front-end.
// --once evaluates every plugged-in device and prints the plan;
// the long-running daemon (udev watch + host supervision) is next.
#include "longene/broker.hpp"
#include "longene/store.hpp"
#include "longene/usb.hpp"
#include "longene/version.hpp"
#include <cstdio>
#include <iostream>
#include <string>

using namespace longene;

static int run_once() {
    DriverStore store(default_store_path());
    auto installed = store.list();
    Policy policy = Policy::load(Policy::default_path());
    auto devices = enumerate_usb_sysfs();
    std::cout << "longened " << kVersion << ": " << devices.size()
              << " device(s), " << installed.size() << " installed driver(s)\n";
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
            auto key = ClaimManager::usb_key(d.vendor_id, d.product_id, id);
            auto claim = claims.claim(key, "longened", held_by);
            std::cout << "      claim: "
                      << (claim.valid ? "acquired (host start is the URB-shim step)"
                                      : "held by " + held_by)
                      << "\n";
        }
    }
    return 0;
}

int main(int argc, char** argv) {
    std::string arg = argc >= 2 ? argv[1] : "--help";
    if (arg == "--version") {
        std::cout << "longened " << kVersion << "\n";
        return 0;
    }
    if (arg == "--once") return run_once();
    std::cout << "longened " << kVersion << " (" << kCodename << ")\n"
              << "Device broker: policy, tier routing, device claiming.\n"
              << "Usage: longened --once    evaluate plugged-in devices now\n"
              << "       longened --version\n"
              << "Long-running daemon mode (udev watch) is the next step.\n";
    return arg == "--help" || arg == "-h" ? 0 : 2;
}
