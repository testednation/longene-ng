#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace longene {

// Minimal, bounds-checked PE header parser (M0). Later milestones add
// relocations, imports and actual loading in the driver host.
struct PeInfo {
    uint16_t machine = 0;          // 0x8664 x64, 0x014c x86, 0xaa64 ARM64
    uint16_t num_sections = 0;
    uint32_t characteristics = 0;
    uint32_t entry_point_rva = 0;
    uint16_t subsystem = 0;        // 1 = native (kernel drivers)
    bool is_pe32_plus = false;
    bool is_dll = false;
    std::vector<std::string> section_names;
};

struct PeResult {
    bool ok = false;
    std::string error;
    PeInfo info;
};

PeResult parse_pe(const std::vector<uint8_t>& bytes);
const char* machine_name(uint16_t machine);

}  // namespace longene
