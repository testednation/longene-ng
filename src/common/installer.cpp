#include "longene/installer.hpp"
#include "longene/pe.hpp"
#include <algorithm>
#include <cctype>
#include <set>

namespace longene {
namespace {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}

bool contains_ci(const std::string& haystack, const std::string& needle) {
    return lower(haystack).find(lower(needle)) != std::string::npos;
}

// Pull printable ASCII and UTF-16LE strings out of the binary.
std::vector<std::string> extract_strings(const std::vector<uint8_t>& bytes) {
    std::vector<std::string> out;
    std::string current;
    for (uint8_t b : bytes) {
        if (b >= 0x20 && b < 0x7f) {
            current += static_cast<char>(b);
        } else {
            if (current.size() >= 4) out.push_back(current);
            current.clear();
        }
    }
    if (current.size() >= 4) out.push_back(current);
    current.clear();
    for (size_t i = 0; i + 1 < bytes.size(); i += 2) {
        uint8_t lo = bytes[i], hi = bytes[i + 1];
        if (hi == 0 && lo >= 0x20 && lo < 0x7f) {
            current += static_cast<char>(lo);
        } else {
            if (current.size() >= 4) out.push_back(current);
            current.clear();
        }
    }
    if (current.size() >= 4) out.push_back(current);
    return out;
}

bool ends_with_ci(const std::string& s, const std::string& suffix) {
    if (s.size() < suffix.size()) return false;
    return lower(s.substr(s.size() - suffix.size())) == lower(suffix);
}

}  // namespace

const char* verdict_name(InstallerVerdict verdict) {
    switch (verdict) {
        case InstallerVerdict::DriverlessHid: return "driverless (HID)";
        case InstallerVerdict::InfPackage: return "INF driver package";
        case InstallerVerdict::ServiceRuntime: return "service runtime";
        case InstallerVerdict::InstallerOnly: return "installer only";
        case InstallerVerdict::Unknown: return "unknown";
    }
    return "unknown";
}

InstallerReport analyze_installer(const std::vector<uint8_t>& bytes,
                                  const std::string& filename) {
    InstallerReport report;
    auto strings = extract_strings(bytes);
    std::string all;
    for (const auto& s : strings) { all += s; all += '\n'; }

    // Embedded driver files mentioned anywhere in the package.
    std::set<std::string> seen;
    for (const auto& s : strings) {
        // Trim to the last path component-ish token.
        for (const char* ext : {".inf", ".sys", ".cat", ".msi"}) {
            size_t pos = lower(s).find(ext);
            if (pos == std::string::npos) continue;
            size_t start = s.find_last_of(" \\/\"'=:;,()[]", pos);
            start = start == std::string::npos ? 0 : start + 1;
            std::string name = s.substr(start, pos - start + 4);
            if (name.size() > 4 && name.size() < 80 &&
                seen.insert(lower(name)).second)
                report.embedded_files.push_back(name);
        }
    }
    std::sort(report.embedded_files.begin(), report.embedded_files.end());
    auto has_ext = [&](const std::string& ext) {
        for (const auto& f : report.embedded_files)
            if (ends_with_ci(f, ext)) return true;
        return false;
    };

    bool is_msi = bytes.size() >= 8 && bytes[0] == 0xd0 && bytes[1] == 0xcf &&
                  bytes[2] == 0x11 && bytes[3] == 0xe0;
    bool is_zip = bytes.size() > 4 && bytes[0] == 'P' && bytes[1] == 'K' &&
                  bytes[2] == 3 && bytes[3] == 4;
    auto pe = parse_pe(bytes);
    bool is_pe = pe.ok;

    if (is_msi) report.kind = "MSI package";
    else if (is_zip) report.kind = "ZIP archive";
    else if (contains_ci(all, "Nullsoft")) report.kind = "NSIS installer";
    else if (contains_ci(all, "Inno Setup")) report.kind = "Inno Setup installer";
    else if (contains_ci(all, "InstallShield")) report.kind = "InstallShield installer";
    else if (contains_ci(all, "WixBurn") || contains_ci(all, "WiX Toolset"))
        report.kind = "WiX Burn installer";
    else if (is_pe) report.kind = "Windows program (PE)";
    else report.kind = "unrecognised file";
    if (is_pe)
        report.notes.push_back(std::string("architecture: ") +
                               (pe.info.is_pe32_plus ? "64-bit" : "32-bit"));

    // Service-runtime fingerprints: a licence service, not just a driver.
    static const char* kServiceHints[] = {
        "hasplms", "aksusbd", "aksfridge", "Sentinel LDK License Manager",
        "CodeMeter", "CmWebAdmin", "WibuKey", "klserver",
        "License Manager service", "licence service", "license service",
    };
    bool service = false;
    for (const char* hint : kServiceHints)
        if (contains_ci(all, hint)) {
            service = true;
            report.notes.push_back(std::string("service component: ") + hint);
        }

    bool driverless = contains_ci(all, "driverless") ||
                      contains_ci(all, "no driver") ||
                      contains_ci(all, "HID mode") ||
                      contains_ci(all, "without driver");

    if (service) {
        report.verdict = InstallerVerdict::ServiceRuntime;
        report.explanation =
            "This installs a Windows licence service plus a driver. "
            "Longene-ng cannot just run the installer: the service "
            "needs a shim (planned) or the Tier 4 micro-VM. The "
            "physical dongle is still required either way.";
    } else if (has_ext(".inf") && has_ext(".sys")) {
        report.verdict = InstallerVerdict::InfPackage;
        report.explanation =
            "This contains an INF driver package. Extract it, then "
            "'longenectl install <folder>' hash-pins it and the "
            "sandboxed hosted-driver path can use it with the real "
            "dongle plugged in.";
    } else if (driverless && !has_ext(".sys")) {
        report.verdict = InstallerVerdict::DriverlessHid;
        report.explanation =
            "This dongle family is driverless/HID: no Windows driver "
            "to install. Longene-ng's Tier 1 HID path is the route; "
            "plug the dongle in and check 'longenectl plan'.";
    } else if (is_msi || is_zip || is_pe) {
        report.verdict = InstallerVerdict::InstallerOnly;
        report.explanation =
            "A setup program whose driver payload is not visible "
            "without extracting it (Windows/Wine or an archive tool). "
            "Extract it and re-check the folder for .inf/.sys files; "
            "do not run vendor installers blindly.";
    } else {
        report.verdict = InstallerVerdict::Unknown;
        report.explanation =
            "Not recognised as a Windows installer or driver package. "
            "Check the file came from the dongle maker (" + filename +
            ") and try the maker's official download page.";
    }
    return report;
}

}  // namespace longene
