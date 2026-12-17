// longene-host -- driver host. inspect: PE report. load: map a real
// .sys, resolve its imports against shims, optionally call DriverEntry.
#include "longene/loader.hpp"
#include "longene/pe.hpp"
#include "longene/version.hpp"
#include "../headers/longene/driver_abi.h"
#include <fstream>
#include <iostream>
#include <string>

static std::vector<uint8_t> read_file(const char* path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

static int cmd_inspect(const char* path) {
    auto bytes = read_file(path);
    if (bytes.empty()) { std::cerr << "cannot open " << path << "\n"; return 2; }
    auto r = longene::parse_pe(bytes);
    if (!r.ok) { std::cerr << "PE parse failed: " << r.error << "\n"; return 1; }
    const auto& i = r.info;
    std::cout << path << "\n"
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

static int cmd_load(const char* path, bool call_entry) {
    auto bytes = read_file(path);
    if (bytes.empty()) { std::cerr << "cannot open " << path << "\n"; return 2; }
    auto shims = longene::ShimRegistry::with_builtins();
    std::string error;
    auto driver = longene::LoadedDriver::load(bytes, shims, error);
    if (!driver) {
        std::cout << "Could not load that driver: " << error << "\n";
        return 1;
    }
    std::cout << "Loaded " << path << " into memory (no driver code has run yet).\n"
              << "It asks for " << driver->imports().size()
              << " Windows kernel functions:\n";
    for (const auto& import : driver->imports())
        std::cout << "  " << (import.resolved ? "[ok]      " : "[missing] ")
                  << import.dll << "!" << import.name << "\n";
    auto missing = driver->unresolved();
    if (!missing.empty())
        std::cout << missing.size()
                  << " function(s) do not have a Linux equivalent yet; calls to\n"
                  << "them safely return 'not supported' instead of crashing.\n";
    if (!call_entry) {
        std::cout << "Add --call-entry to actually start the driver (DriverEntry).\n";
        return 0;
    }
    std::cout << "Starting the driver now. Note: until the sandbox lands, this\n"
              << "runs the vendor code in this process -- only do this with\n"
              << "drivers you trust.\n";
    LONGENE_DRIVER_OBJECT object{};
    auto status = driver->call_driver_entry(&object, u"\\Registry\\Machine\\Longene");
    if (!status) {
        std::cout << "This driver cannot start here (needs an x64 driver on an\n"
                  << "x86_64 machine).\n";
        return 1;
    }
    std::cout << "DriverEntry returned status 0x" << std::hex
              << static_cast<uint32_t>(*status) << std::dec
              << (*status == 0 ? " (success)" : "") << "\n";
    if (object.magic_out == LONGENE_DRIVER_MAGIC)
        std::cout << "Synthetic driver check: magic OK, dispatch table set: "
                  << (object.MajorFunction[LONGENE_IRP_MJ_DEVICE_CONTROL]
                          ? "yes" : "no")
                  << "\n";
    return *status == 0 ? 0 : 1;
}

int main(int argc, char** argv) {
    if (argc >= 2 && std::string(argv[1]) == "--version") {
        std::cout << "longene-host " << longene::kVersion << "\n";
        return 0;
    }
    if (argc >= 3 && std::string(argv[1]) == "inspect") return cmd_inspect(argv[2]);
    if (argc >= 3 && std::string(argv[1]) == "load") {
        bool call_entry = argc >= 4 && std::string(argv[3]) == "--call-entry";
        return cmd_load(argv[2], call_entry);
    }
    std::cout << "Usage: longene-host inspect <driver.sys>\n"
              << "       longene-host load <driver.sys> [--call-entry]\n"
              << "       longene-host --version\n";
    return 2;
}
