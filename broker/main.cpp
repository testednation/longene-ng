// longened -- device broker. M0 stub; PnP tree/INF/policy/routing land in M1-M2.
#include "longene/version.hpp"
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    std::string arg = argc >= 2 ? argv[1] : "--help";
    if (arg == "--version") {
        std::cout << "longened " << longene::kVersion << "\n";
        return 0;
    }
    std::cout << "longened " << longene::kVersion << " (" << longene::kCodename << ")\n"
              << "Device broker: virtual PnP tree, INF/driver store, policy, "
                 "tier routing,\ndriver-host supervision. Daemon mode lands in M1-M2; "
                 "see docs/DESIGN.md.\n";
    return arg == "--help" || arg == "-h" ? 0 : 2;
}
