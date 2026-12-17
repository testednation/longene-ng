#include "longene/inf.hpp"
#include <algorithm>
#include <cctype>

namespace longene {
namespace {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}
std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}
std::string unquote(std::string s) {
    s = trim(s);
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') {
        s = s.substr(1, s.size() - 2);
        // INF escapes a quote inside a quoted string by doubling it.
        std::string out;
        for (size_t i = 0; i < s.size(); ++i) {
            if (s[i] == '"' && i + 1 < s.size() && s[i + 1] == '"') ++i;
            out += s[i];
        }
        return out;
    }
    return s;
}
// Split on commas that are not inside quotes.
std::vector<std::string> split_values(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    bool in_quotes = false;
    for (char c : s) {
        if (c == '"') in_quotes = !in_quotes;
        if (c == ',' && !in_quotes) { out.push_back(unquote(cur)); cur.clear(); }
        else cur += c;
    }
    out.push_back(unquote(cur));
    return out;
}
// Remove a ';' comment that is not inside quotes.
std::string strip_comment(const std::string& s) {
    bool in_quotes = false;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '"') in_quotes = !in_quotes;
        if (s[i] == ';' && !in_quotes) return s.substr(0, i);
    }
    return s;
}

std::string utf16_to_utf8(const std::vector<uint8_t>& bytes, bool big_endian) {
    std::string out;
    for (size_t i = 2; i + 1 < bytes.size(); i += 2) {
        uint16_t u = big_endian ? uint16_t((bytes[i] << 8) | bytes[i + 1])
                                : uint16_t(bytes[i] | (bytes[i + 1] << 8));
        if (u < 0x80) out += static_cast<char>(u);
        else if (u < 0x800) {
            out += static_cast<char>(0xc0 | (u >> 6));
            out += static_cast<char>(0x80 | (u & 0x3f));
        } else {
            out += static_cast<char>(0xe0 | (u >> 12));
            out += static_cast<char>(0x80 | ((u >> 6) & 0x3f));
            out += static_cast<char>(0x80 | (u & 0x3f));
        }
    }
    return out;
}
}  // namespace

std::optional<InfFile> InfFile::parse_bytes(const std::vector<uint8_t>& bytes,
                                            std::vector<std::string>& errors) {
    if (bytes.size() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe)
        return parse_text(utf16_to_utf8(bytes, false), errors);
    if (bytes.size() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff)
        return parse_text(utf16_to_utf8(bytes, true), errors);
    size_t start = 0;
    if (bytes.size() >= 3 && bytes[0] == 0xef && bytes[1] == 0xbb && bytes[2] == 0xbf)
        start = 3;
    return parse_text(std::string(bytes.begin() + start, bytes.end()), errors);
}

std::optional<InfFile> InfFile::parse_text(const std::string& text,
                                           std::vector<std::string>& errors) {
    InfFile inf;
    // Join line continuations (trailing backslash) first.
    std::vector<std::string> lines;
    std::string cur;
    for (size_t i = 0; i <= text.size(); ++i) {
        if (i == text.size() || text[i] == '\n') {
            std::string line = trim(strip_comment(cur));
            cur.clear();
            if (!line.empty() && line.back() == '\\') {
                cur = line.substr(0, line.size() - 1);
                continue;
            }
            lines.push_back(line);
        } else if (text[i] != '\r') {
            cur += text[i];
        }
    }

    InfSection* current = nullptr;
    for (const std::string& line : lines) {
        if (line.empty()) continue;
        if (line.front() == '[') {
            size_t close = line.find(']');
            if (close == std::string::npos) {
                errors.push_back("malformed section header: " + line);
                continue;
            }
            inf.sections_.push_back(InfSection{trim(line.substr(1, close - 1)), {}});
            current = &inf.sections_.back();
            continue;
        }
        if (!current) {
            errors.push_back("entry outside any section: " + line);
            continue;
        }
        InfEntry entry;
        size_t eq = line.find('=');
        if (eq == std::string::npos) {
            entry.values = split_values(line);
        } else {
            entry.key = unquote(line.substr(0, eq));
            entry.values = split_values(line.substr(eq + 1));
        }
        current->entries.push_back(std::move(entry));
    }
    if (inf.sections_.empty()) {
        errors.push_back("no sections found -- is this really an INF file?");
        return std::nullopt;
    }
    if (const InfSection* strings = inf.section("Strings")) {
        for (const auto& e : strings->entries)
            if (!e.key.empty() && !e.values.empty())
                inf.strings_.push_back({lower(e.key), e.values[0]});
    }
    // Expand %Strings% in place (except the Strings section itself).
    for (auto& section : inf.sections_) {
        if (lower(section.name) == "strings") continue;
        for (auto& entry : section.entries) {
            entry.key = inf.expand(entry.key);
            for (auto& v : entry.values) v = inf.expand(v);
        }
    }
    return inf;
}

std::string InfFile::expand(const std::string& value) const {
    std::string out;
    for (size_t i = 0; i < value.size();) {
        if (value[i] == '%') {
            size_t close = value.find('%', i + 1);
            if (close != std::string::npos && close > i + 1) {
                std::string name = lower(value.substr(i + 1, close - i - 1));
                auto it = std::find_if(strings_.begin(), strings_.end(),
                                       [&](auto& kv) { return kv.first == name; });
                if (it != strings_.end()) { out += it->second; i = close + 1; continue; }
            }
        }
        out += value[i++];
    }
    return out;
}

const InfSection* InfFile::section(const std::string& name) const {
    std::string want = lower(name);
    for (const auto& s : sections_)
        if (lower(s.name) == want) return &s;
    return nullptr;
}

std::string InfFile::get(const std::string& section_name,
                         const std::string& key) const {
    const InfSection* s = section(section_name);
    if (!s) return "";
    std::string want = lower(key);
    for (const auto& e : s->entries)
        if (lower(e.key) == want && !e.values.empty()) return e.values[0];
    return "";
}

DriverPackageInfo describe_package(const InfFile& inf) {
    DriverPackageInfo info;
    info.provider = inf.get("Version", "Provider");
    info.class_name = inf.get("Version", "Class");
    info.class_guid = inf.get("Version", "ClassGuid");
    info.catalog_file = inf.get("Version", "CatalogFile");
    if (const InfSection* v = inf.section("Version")) {
        for (const auto& e : v->entries)
            if (lower(e.key) == "driverver" && !e.values.empty()) {
                info.driver_date = e.values[0];
                if (e.values.size() > 1) info.driver_version = e.values[1];
            }
    }

    // [Manufacturer] names the model sections, possibly per-architecture:
    //   %Mfg% = Models, NTamd64, NTarm64
    std::vector<std::string> model_sections;
    if (const InfSection* mfg = inf.section("Manufacturer")) {
        for (const auto& e : mfg->entries) {
            if (e.values.empty()) continue;
            model_sections.push_back(e.values[0]);
            for (size_t i = 1; i < e.values.size(); ++i)
                model_sections.push_back(e.values[0] + "." + e.values[i]);
        }
    }
    for (const std::string& name : model_sections) {
        const InfSection* models = inf.section(name);
        if (!models) continue;
        for (const auto& e : models->entries) {
            if (e.values.size() < 2) continue;
            InfModel model;
            model.description = e.key;
            model.install_section = e.values[0];
            model.hardware_ids.assign(e.values.begin() + 1, e.values.end());
            info.models.push_back(std::move(model));
        }
    }
    if (info.models.empty())
        info.warnings.push_back("no device models found (no [Manufacturer] models)");

    // Walk each install section: CopyFiles, AddService, co-installers.
    auto scan_install = [&](const std::string& base) {
        for (const char* suffix_c : {"", ".NTamd64", ".NTarm64", ".NT"}) {
            const std::string suffix = suffix_c;
          for (const char* sub : {"", ".Services"}) {
            const InfSection* s = inf.section(base + suffix + sub);
            if (!s) continue;
            for (const auto& e : s->entries) {
                std::string key = lower(e.key);
                if (key == "copyfiles") {
                    for (const std::string& list_name : e.values)
                        if (const InfSection* files = inf.section(list_name))
                            for (const auto& f : files->entries) {
                                if (!f.key.empty()) info.copy_files.push_back(f.key);
                                else if (!f.values.empty())
                                    info.copy_files.push_back(f.values[0]);
                            }
                } else if (key == "addservice" && e.values.size() >= 3) {
                    InfService svc;
                    svc.name = e.values[0];
                    if (inf.section(e.values[2])) {
                        svc.display_name = inf.get(e.values[2], "DisplayName");
                        std::string binary = inf.get(e.values[2], "ServiceBinary");
                        size_t slash = binary.find_last_of("\\/");
                        svc.binary = slash == std::string::npos
                                         ? binary : binary.substr(slash + 1);
                    }
                    info.services.push_back(std::move(svc));
                }
            }
          }
            // <Install>.CoInstallers / .Wdf sections
            if (inf.section(base + suffix + ".CoInstallers")) info.has_coinstaller = true;
            if (const InfSection* wdf = inf.section(base + suffix + ".Wdf")) {
                info.is_kmdf = true;
                for (const auto& e : wdf->entries)
                    if (lower(e.key) == "kmdfservice") info.is_kmdf = true;
            }
        }
    };
    for (const auto& model : info.models) scan_install(model.install_section);

    std::sort(info.copy_files.begin(), info.copy_files.end());
    info.copy_files.erase(
        std::unique(info.copy_files.begin(), info.copy_files.end(),
                    [](const std::string& a, const std::string& b) {
                        return lower(a) == lower(b);
                    }),
        info.copy_files.end());
    if (info.has_coinstaller)
        info.warnings.push_back(
            "package has a co-installer (arbitrary installer code); Tier 4 hint");
    return info;
}

std::optional<std::pair<uint16_t, uint16_t>> parse_usb_hardware_id(
    const std::string& hardware_id) {
    std::string id = lower(hardware_id);
    auto grab = [&](const std::string& marker) -> std::optional<uint16_t> {
        size_t pos = id.find(marker);
        if (pos == std::string::npos || pos + marker.size() + 4 > id.size())
            return std::nullopt;
        try {
            return static_cast<uint16_t>(
                std::stoul(id.substr(pos + marker.size(), 4), nullptr, 16));
        } catch (...) { return std::nullopt; }
    };
    auto vid = grab("vid_");
    auto pid = grab("pid_");
    if (!vid || !pid) return std::nullopt;
    return std::pair{*vid, *pid};
}

}  // namespace longene
