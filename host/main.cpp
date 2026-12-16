// longene-host -- sandboxed driver host. M0: PE inspection only.
// M1 adds the IRP engine; M2 loads real vendor drivers in Tier 2.
#include "longene/pe.hpp"
#include "longene/version.hpp"
#include <fstream>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    if (argc >= 2 && std::string(argv[1]) == "--version") {
        std::cout << "longene-host " << longene::kVersion << "\n";
        return 0;
    }
    if (argc < 3 || std::string(argv[1]) != "inspect") {
        std::cout << "Usage: longene-host inspect <driver.sys>\n"
                  << "       longene-host --version\n";
        return 2;
    }
    std::ifstream in(argv[2], std::ios::binary);
    if (!in) { std::cerr << "cannot open " << argv[2] << "\n"; return 2; }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
    auto r = longene::parse_pe(bytes);
    if (!r.ok) { std::cerr << "PE parse failed: " << r.error << "\n"; return 1; }
    const auto& i = r.info;
    std::cout << argv[2] << "\n"
              << "  machine:    " << longene::machine_name(i.machine)
              << (i.is_pe32_plus ? " (PE32+)" : " (PE32)") << "\n"
              << "  subsystem:  " << i.subsystem
              << (i.subsystem == 1 ? " (native/kernel)" : " (not native -- user-mode image?)")
              << "\n"
              << "  dll:        " << (i.is_dll ? "yes" : "no") << "\n"
              << "  entry RVA:  0x" << std::hex << i.entry_point_rva << std::dec << "\n"
              << "  sections:   ";
    for (const auto& s : i.section_names) std::cout << s << " ";
    std::cout << "\n";
    if (i.machine == 0x014c)
        std::cout << "  note: 32-bit driver -- needs the 32-bit host process.\n";
    return 0;
}
