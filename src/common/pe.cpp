#include "longene/pe.hpp"
#include <cstring>

namespace longene {
namespace {
bool read_u16(const std::vector<uint8_t>& b, size_t off, uint16_t& out) {
    if (off + 2 > b.size()) return false;
    out = static_cast<uint16_t>(b[off] | (b[off + 1] << 8));
    return true;
}
bool read_u32(const std::vector<uint8_t>& b, size_t off, uint32_t& out) {
    if (off + 4 > b.size()) return false;
    out = static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8) |
          (static_cast<uint32_t>(b[off + 2]) << 16) |
          (static_cast<uint32_t>(b[off + 3]) << 24);
    return true;
}
}  // namespace

const char* machine_name(uint16_t machine) {
    switch (machine) {
        case 0x8664: return "x64";
        case 0x014c: return "x86";
        case 0xaa64: return "ARM64";
        case 0x01c0: return "ARM";
        default: return "unknown";
    }
}

PeResult parse_pe(const std::vector<uint8_t>& b) {
    PeResult r;
    auto fail = [&](const char* msg) { r.error = msg; return r; };

    uint16_t mz = 0;
    if (!read_u16(b, 0, mz) || mz != 0x5a4d) return fail("missing MZ signature");
    uint32_t pe_off = 0;
    if (!read_u32(b, 0x3c, pe_off)) return fail("truncated DOS header");
    uint32_t sig = 0;
    if (!read_u32(b, pe_off, sig) || sig != 0x00004550)  // "PE\0\0"
        return fail("missing PE signature");

    const size_t coff = static_cast<size_t>(pe_off) + 4;
    uint16_t opt_size = 0;
    uint16_t chars = 0;
    if (!read_u16(b, coff + 0, r.info.machine) ||
        !read_u16(b, coff + 2, r.info.num_sections) ||
        !read_u16(b, coff + 16, opt_size) || !read_u16(b, coff + 18, chars))
        return fail("truncated COFF header");
    r.info.characteristics = chars;
    r.info.is_dll = (chars & 0x2000) != 0;

    const size_t opt = coff + 20;
    uint16_t magic = 0;
    if (opt_size >= 2 && read_u16(b, opt, magic)) {
        r.info.is_pe32_plus = (magic == 0x20b);
        if (magic != 0x20b && magic != 0x10b) return fail("unknown optional-header magic");
        read_u32(b, opt + 16, r.info.entry_point_rva);
        // Subsystem offset differs between PE32 (68) and PE32+ (68) -- both 68.
        read_u16(b, opt + 68, r.info.subsystem);
    }

    const size_t sections = opt + opt_size;
    for (uint16_t i = 0; i < r.info.num_sections; ++i) {
        const size_t s = sections + static_cast<size_t>(i) * 40;
        if (s + 8 > b.size()) return fail("truncated section table");
        char name[9] = {};
        std::memcpy(name, b.data() + s, 8);
        r.info.section_names.emplace_back(name);
    }
    r.ok = true;
    return r;
}

}  // namespace longene
