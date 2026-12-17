#pragma once
// M2: Windows INF parser. An INF is the instruction sheet that ships
// with a driver: which devices it supports (hardware IDs), which files
// to copy, which service to create, which registry values to set.
// Real-world INFs are messy -- UTF-16, %String% substitution, comments,
// line continuations, NTamd64 model sections -- so the parser handles
// all of that and reports problems instead of guessing.
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace longene {

struct InfEntry {
    std::string key;                    // left of '=' (may be empty)
    std::vector<std::string> values;    // comma-split, unquoted, expanded
};
struct InfSection {
    std::string name;
    std::vector<InfEntry> entries;
};

class InfFile {
  public:
    // Accepts UTF-16LE/BE (BOM), UTF-8 (BOM or not), and plain ANSI text.
    static std::optional<InfFile> parse_bytes(const std::vector<uint8_t>& bytes,
                                              std::vector<std::string>& errors);
    static std::optional<InfFile> parse_text(const std::string& text,
                                             std::vector<std::string>& errors);

    const std::vector<InfSection>& sections() const { return sections_; }
    const InfSection* section(const std::string& name) const;  // case-insensitive
    // First value of key in section, %Strings% expanded; "" if absent.
    std::string get(const std::string& section, const std::string& key) const;
    std::string expand(const std::string& value) const;

  private:
    std::vector<InfSection> sections_;
    std::vector<std::pair<std::string, std::string>> strings_;  // lowercased key
};

struct InfModel {
    std::string description;
    std::string install_section;
    std::vector<std::string> hardware_ids;  // e.g. USB\VID_0529&PID_0001
};
struct InfService {
    std::string name;
    std::string display_name;
    std::string binary;  // e.g. vendor.sys
};

struct DriverPackageInfo {
    std::string provider;
    std::string driver_date;
    std::string driver_version;
    std::string class_name;
    std::string class_guid;
    std::string catalog_file;
    std::vector<InfModel> models;
    std::vector<InfService> services;
    std::vector<std::string> copy_files;
    bool has_coinstaller = false;  // arbitrary installer code -> Tier 4 hint
    bool is_kmdf = false;          // KmdfService / WDF coinstaller present
    std::vector<std::string> warnings;
};

DriverPackageInfo describe_package(const InfFile& inf);

// USB\VID_0529&PID_0001 (&REV_/&MI_ suffixes tolerated) -> {0x0529, 0x0001}
std::optional<std::pair<uint16_t, uint16_t>> parse_usb_hardware_id(
    const std::string& hardware_id);

}  // namespace longene
