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

// Payload extraction (2.6.0): unpack a driver payload WITHOUT ever
// executing vendor code. Supported: ZIP archives (stored + deflate
// entries), ZIP payloads embedded in a PE file, and CAB payloads
// (WiX Burn containers, MSI-embedded cabinets; MSZIP/stored).
// MSI extraction (3.1.0) also reads the MSI database tables and
// restores real file names/target folders over the cabinet's
// hashed fil<hash> names, so an INF package folder comes out
// directly installable.
// NSIS / Inno / InstallShield / LZX payloads are detected and
// answered with plain-language guidance instead -- never a fake
// success.
//
// Safety rules, always: absolute paths and ".." traversal are
// rejected, entry count and total extracted size are capped, nothing
// is written outside the output folder, and existing files are not
// overwritten unless the output folder is fresh/empty or force=true.
struct ExtractOptions {
    bool force = false;
    size_t max_entries = 4096;
    uint64_t max_total_bytes = 512ull * 1024 * 1024;
    uint64_t max_entry_bytes = 256ull * 1024 * 1024;
};

struct ExtractResult {
    bool ok = false;         // files were extracted
    bool supported = false;  // format is one we can extract
    std::string kind;        // as in InstallerReport
    std::string out_dir;
    std::vector<std::string> extracted_files;    // relative to out_dir
    std::vector<std::string> rejected_entries;   // unsafe/unsupported names
    std::vector<std::string> driver_package_dirs;  // folders holding .inf
    std::string explanation;   // plain language, beginner-first
    std::string next_command;  // exact next step, when there is one
};

ExtractResult extract_installer(const std::vector<uint8_t>& bytes,
                                const std::string& filename,
                                const std::string& out_dir,
                                const ExtractOptions& options = {});

}  // namespace longene
