#include "longene/compat.hpp"
#include <sstream>

namespace longene {

std::vector<CompatEntry> parse_compat_db(const std::string& text) {
    std::vector<CompatEntry> entries;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        size_t first = line.find_first_not_of(" \t\r");
        if (first == std::string::npos || line[first] == '#') continue;
        std::istringstream fields(line);
        std::string id, tier;
        if (!(fields >> id >> tier)) continue;
        size_t colon = id.find(':');
        if (colon == std::string::npos) continue;
        try {
            CompatEntry entry;
            entry.vendor_id = static_cast<uint16_t>(
                std::stoul(id.substr(0, colon), nullptr, 16));
            entry.product_id = static_cast<uint16_t>(
                std::stoul(id.substr(colon + 1), nullptr, 16));
            entry.tier = tier;
            std::string rest;
            std::getline(fields, rest);
            size_t start = rest.find_first_not_of(" \t");
            entry.note = start == std::string::npos ? "" : rest.substr(start);
            entries.push_back(entry);
        } catch (...) {
            continue;  // skip malformed lines, never crash on data
        }
    }
    return entries;
}

std::optional<CompatEntry> lookup_compat(const std::vector<CompatEntry>& db,
                                         uint16_t vendor_id,
                                         uint16_t product_id) {
    for (const auto& entry : db)
        if (entry.vendor_id == vendor_id && entry.product_id == product_id)
            return entry;
    return std::nullopt;
}

std::vector<CompatEntry> builtin_compat_db() {
    return parse_compat_db(
        "# Longene-ng compatibility database (seed)\n"
        "# VID:PID tier note -- only tested devices belong here.\n"
        "0529:0001 2 Aladdin-style test ID used by the synthetic dongle\n"
        "0000:0000 unsupported placeholder, not a real device\n");
}

}  // namespace longene
