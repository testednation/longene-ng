#pragma once
// Compatibility database: known devices and the tier that works for
// them, so beginners get "this dongle is known to work" instead of a
// guess. Entries are plain text, one per line:
//   VID:PID tier note...
// Lines starting with # are comments. Tier is 0-4 or "unsupported".
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace longene {

struct CompatEntry {
    uint16_t vendor_id = 0;
    uint16_t product_id = 0;
    std::string tier;  // "0".."4" or "unsupported"
    std::string note;
};

std::vector<CompatEntry> parse_compat_db(const std::string& text);
std::optional<CompatEntry> lookup_compat(const std::vector<CompatEntry>& db,
                                         uint16_t vendor_id,
                                         uint16_t product_id);
// Built-in seed entries (synthetic/test devices only until real
// hardware reports come in -- never claim untested devices work).
std::vector<CompatEntry> builtin_compat_db();

}  // namespace longene
