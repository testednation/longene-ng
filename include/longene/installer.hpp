#pragma once
// Installer checker: given a dongle vendor's Windows installer (or
// driver package), work out what it actually contains and whether
// Longene-ng can use it -- without running untrusted vendor code.
//
// Verdicts, in plain language:
//  - DriverlessHid:   no driver needed; Tier 1 HID path applies.
//  - InfPackage:      INF+.sys inside; `longenectl install` can
//                     hash-pin it and the hosted-driver path applies.
//  - ServiceRuntime:  installs a Windows service + driver (Sentinel,
//                     CodeMeter style); needs the service shim or
//                     Tier 4 micro-VM, installer alone is not enough.
//  - InstallerOnly:   a setup program whose payload we cannot see
//                     without extracting it on Windows/Wine first.
//  - Unknown:         not recognised; say so, never guess.
#include <cstdint>
#include <string>
#include <vector>

namespace longene {

enum class InstallerVerdict {
    DriverlessHid,
    InfPackage,
    ServiceRuntime,
    InstallerOnly,
    Unknown,
};

struct InstallerReport {
    std::string kind;  // "NSIS installer", "MSI package", "ZIP archive", ...
    InstallerVerdict verdict = InstallerVerdict::Unknown;
    std::vector<std::string> embedded_files;  // .inf/.sys/.cat/.msi seen
    std::vector<std::string> notes;
    std::string explanation;  // plain language, beginner-first
};

InstallerReport analyze_installer(const std::vector<uint8_t>& bytes,
                                  const std::string& filename);
const char* verdict_name(InstallerVerdict verdict);

}  // namespace longene
