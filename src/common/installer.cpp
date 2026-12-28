#include "longene/installer.hpp"
#include "longene/pe.hpp"
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fcntl.h>
#include <set>
#include <sys/wait.h>
#include <unistd.h>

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
            "This contains an INF driver package. Unpack it with "
            "'longenectl extract-installer <file>' (nothing is run), "
            "then 'longenectl install <folder>' hash-pins it and the "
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

// ------------------------------------------------------------------
// Payload extraction. See installer.hpp for the safety rules.
// ------------------------------------------------------------------
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#ifdef LONGENE_HAVE_ZLIB
#include <zlib.h>
#endif

namespace longene {
namespace {

namespace fs = std::filesystem;

uint16_t rd16(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint16_t>(b[off] | (b[off + 1] << 8));
}
uint32_t rd32(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint32_t>(b[off]) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}
uint64_t rd64(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint64_t>(rd32(b, off)) |
           (static_cast<uint64_t>(rd32(b, off + 4)) << 32);
}

uint32_t crc32_of(const uint8_t* data, size_t len, uint32_t crc = 0) {
#ifdef LONGENE_HAVE_ZLIB
    return static_cast<uint32_t>(::crc32(crc, data, static_cast<uInt>(len)));
#else
    crc = ~crc;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int k = 0; k < 8; ++k)
            crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    return ~crc;
#endif
}

struct ZipEntry {
    std::string name;        // normalised, '/'-separated, relative
    uint16_t method = 0;     // 0 stored, 8 deflate
    uint32_t crc = 0;
    uint64_t comp_size = 0;
    uint64_t size = 0;
    size_t local_offset = 0; // absolute in `bytes`
    bool is_dir = false;
};

// Normalise an archive entry name, or return "" if it is unsafe:
// absolute paths, drive letters, ".." traversal, NUL bytes.
std::string safe_entry_name(const std::string& raw, bool& is_dir) {
    is_dir = !raw.empty() && (raw.back() == '/' || raw.back() == '\\');
    if (raw.empty() || raw.find('\0') != std::string::npos) return "";
    std::string name = raw;
    std::replace(name.begin(), name.end(), '\\', '/');
    if (name.front() == '/') return "";
    if (name.size() >= 2 && std::isalpha(static_cast<unsigned char>(name[0])) &&
        name[1] == ':')
        return "";
    std::string out;
    size_t pos = 0;
    while (pos <= name.size()) {
        size_t slash = name.find('/', pos);
        std::string part = name.substr(
            pos, slash == std::string::npos ? std::string::npos : slash - pos);
        if (part == "..") return "";
        if (!part.empty() && part != ".") {
            if (!out.empty()) out += '/';
            out += part;
        }
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    return out;
}

// Find and parse the ZIP / ZIP64 central directory. Works for plain ZIP,
// ZIP64 (e.g., MSIX / Autodesk ADIX >65535 entries or large files), and
// self-extracting ZIP payloads embedded after a PE stub.
bool parse_zip(const std::vector<uint8_t>& bytes,
               std::vector<ZipEntry>& entries, std::string& problem) {
    if (bytes.size() < 22) { problem = "file is too small to be a ZIP archive"; return false; }
    size_t scan = std::min<size_t>(bytes.size(), 22 + 65535);
    size_t eocd = SIZE_MAX;
    for (size_t i = bytes.size() - 22 + 1; i-- > bytes.size() - scan;) {
        if (bytes[i] == 'P' && bytes[i + 1] == 'K' && bytes[i + 2] == 5 &&
            bytes[i + 3] == 6 &&
            i + 22 + rd16(bytes, i + 20) == bytes.size()) {
            eocd = i;
            break;
        }
        if (i == 0) break;
    }
    // Authenticode-signed PE self-extracting ZIPs (e.g., WibuKey64.exe) append
    // a WIN_CERTIFICATE signature block after the ZIP EOCD.
    if (eocd == SIZE_MAX && bytes.size() >= 64 && bytes[0] == 'M' &&
        bytes[1] == 'Z') {
        size_t sig_scan = std::min<size_t>(bytes.size(), 262144);
        for (size_t i = bytes.size() - 22 + 1; i-- > bytes.size() - sig_scan;) {
            if (bytes[i] == 'P' && bytes[i + 1] == 'K' && bytes[i + 2] == 5 &&
                bytes[i + 3] == 6) {
                uint32_t cd_sz = rd32(bytes, i + 12);
                uint32_t cd_off = rd32(bytes, i + 16);
                if (cd_sz >= 46 && cd_sz <= i && cd_off <= i - cd_sz) {
                    size_t cd_pos = i - cd_sz;
                    if (std::memcmp(&bytes[cd_pos], "PK\x01\x02", 4) == 0) {
                        eocd = i;
                        break;
                    }
                }
            }
            if (i == 0) break;
        }
    }
    if (eocd == SIZE_MAX) {
        problem = "no ZIP directory found at the end of the file";
        return false;
    }
    uint64_t count = rd16(bytes, eocd + 10);
    uint64_t cd_size = rd32(bytes, eocd + 12);
    uint64_t cd_offset = rd32(bytes, eocd + 16);
    size_t cd_limit = eocd;

    // ZIP64 End of Central Directory Locator (PK\x06\x07) + Record (PK\x06\x06).
    bool has_zip64_sentinel =
        (count == 0xffffu || cd_size == 0xffffffffu || cd_offset == 0xffffffffu);
    if (eocd >= 20 && std::memcmp(&bytes[eocd - 20], "PK\x06\x07", 4) == 0) {
        size_t loc = eocd - 20;
        uint64_t z64_rel = rd64(bytes, loc + 8);
        size_t z64 = SIZE_MAX;
        if (z64_rel <= loc && loc - static_cast<size_t>(z64_rel) >= 56 &&
            std::memcmp(&bytes[static_cast<size_t>(z64_rel)], "PK\x06\x06", 4) == 0) {
            z64 = static_cast<size_t>(z64_rel);
        } else if (loc >= 56) {
            // Self-extracting ZIP64 embedded after a PE stub: locate PK\x06\x06 before locator.
            size_t back = std::min<size_t>(loc, 4096);
            for (size_t j = loc - 56 + 1; j-- > loc - back;) {
                if (std::memcmp(&bytes[j], "PK\x06\x06", 4) == 0) {
                    uint64_t rec_sz = rd64(bytes, j + 4);
                    if (rec_sz >= 44 && j + 12 + rec_sz == loc) {
                        z64 = j;
                        break;
                    }
                }
                if (j == 0) break;
            }
        }
        if (z64 == SIZE_MAX) {
            problem = "corrupt ZIP64 end-of-central-directory record";
            return false;
        }
        uint64_t z64_count = rd64(bytes, z64 + 32);
        uint64_t z64_cd_size = rd64(bytes, z64 + 40);
        uint64_t z64_cd_offset = rd64(bytes, z64 + 48);
        if (count == 0xffffu) count = z64_count;
        if (cd_size == 0xffffffffu) cd_size = z64_cd_size;
        if (cd_offset == 0xffffffffu) cd_offset = z64_cd_offset;
        // Even when EOCD fields weren't saturated (some MSIX/ADIX tools always emit ZIP64),
        // the central directory still ends at z64, not eocd.
        cd_limit = z64;
    } else if (has_zip64_sentinel) {
        problem = "ZIP64 archive is missing its ZIP64 end-of-central-directory locator";
        return false;
    }

    if (cd_offset > cd_limit || cd_size > cd_limit - cd_offset) {
        problem = "the ZIP directory points outside the file (corrupt archive?)";
        return false;
    }
    // Bytes before the archive proper (a PE stub, usually).
    size_t zip_start = cd_limit - static_cast<size_t>(cd_size) - static_cast<size_t>(cd_offset);
    size_t pos = zip_start + static_cast<size_t>(cd_offset);
    for (uint64_t i = 0; i < count; ++i) {
        if (pos + 46 > cd_limit || std::memcmp(&bytes[pos], "PK\x01\x02", 4) != 0) {
            problem = "the ZIP directory is corrupt";
            return false;
        }
        ZipEntry e;
        uint16_t flags = rd16(bytes, pos + 8);
        e.method = rd16(bytes, pos + 10);
        e.crc = rd32(bytes, pos + 16);
        uint32_t raw_comp = rd32(bytes, pos + 20);
        uint32_t raw_uncomp = rd32(bytes, pos + 24);
        e.comp_size = raw_comp;
        e.size = raw_uncomp;
        uint16_t name_len = rd16(bytes, pos + 28);
        uint16_t extra_len = rd16(bytes, pos + 30);
        uint16_t comment_len = rd16(bytes, pos + 32);
        uint32_t ext_attrs = rd32(bytes, pos + 38);
        uint32_t raw_loc = rd32(bytes, pos + 42);
        uint64_t rel_loc = raw_loc;
        if (pos + 46 + name_len + extra_len + comment_len > cd_limit) {
            problem = "the ZIP directory is corrupt";
            return false;
        }
        // Parse ZIP64 Extended Information Extra Field (header ID 0x0001) when needed.
        if (raw_uncomp == 0xffffffffu || raw_comp == 0xffffffffu || raw_loc == 0xffffffffu) {
            size_t ex = pos + 46 + name_len;
            size_t ex_end = ex + extra_len;
            while (ex + 4 <= ex_end) {
                uint16_t hid = rd16(bytes, ex);
                uint16_t hsz = rd16(bytes, ex + 2);
                ex += 4;
                if (ex + hsz > ex_end) break;
                if (hid == 0x0001u) {
                    size_t p = ex;
                    size_t pend = ex + hsz;
                    if (raw_uncomp == 0xffffffffu && p + 8 <= pend) { e.size = rd64(bytes, p); p += 8; }
                    if (raw_comp == 0xffffffffu && p + 8 <= pend) { e.comp_size = rd64(bytes, p); p += 8; }
                    if (raw_loc == 0xffffffffu && p + 8 <= pend) { rel_loc = rd64(bytes, p); p += 8; }
                    break;
                }
                ex += hsz;
            }
        }
        if (rel_loc > bytes.size() || zip_start > bytes.size() - static_cast<size_t>(rel_loc)) {
            problem = "the ZIP entry offset points outside the file (corrupt archive?)";
            return false;
        }
        e.local_offset = zip_start + static_cast<size_t>(rel_loc);
        std::string raw(reinterpret_cast<const char*>(&bytes[pos + 46]), name_len);
        e.name = safe_entry_name(raw, e.is_dir);
        if (e.name.empty() && !e.is_dir) {
            problem = "unsafe file name in archive: '" + raw +
                      "' (absolute paths and '..' are refused)";
            return false;
        }
        if (flags & 1) {
            problem = "entry '" + raw + "' is password-protected; Longene-ng "
                      "cannot open it. Ask the maker for an unprotected "
                      "driver package";
            return false;
        }
        // Unix symlink entries could point outside the output folder.
        if (((ext_attrs >> 16) & 0xf000) == 0xa000) {
            problem = "entry '" + raw + "' is a symbolic link; links are "
                      "refused so nothing can point outside the output folder";
            return false;
        }
        if (!e.is_dir && e.method != 0 && e.method != 8) {
            problem = "entry '" + raw + "' uses compression method " +
                      std::to_string(e.method) +
                      ", which Longene-ng does not support (stored and "
                      "deflate only)";
            return false;
        }
        entries.push_back(e);
        pos += 46 + name_len + extra_len + comment_len;
    }
    return true;
}

// Decompress one entry's data into `out`, verifying size and CRC.
bool inflate_entry(const ZipEntry& e,
                   const uint8_t* data, std::ofstream& out, std::string& problem) {
    uint64_t written = 0;
    uint32_t crc = 0;
    auto emit = [&](const uint8_t* p, size_t n) {
        out.write(reinterpret_cast<const char*>(p), static_cast<std::streamsize>(n));
        crc = crc32_of(p, n, crc);
        written += n;
    };
    if (e.method == 0) {
        if (e.comp_size != e.size) { problem = "stored entry size mismatch"; return false; }
        emit(data, static_cast<size_t>(e.size));
    } else {
#ifdef LONGENE_HAVE_ZLIB
        z_stream zs{};
        zs.next_in = const_cast<Bytef*>(data);
        zs.avail_in = static_cast<uInt>(e.comp_size);
        if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
            problem = "could not start the decompressor";
            return false;
        }
        uint8_t buf[65536];
        int rc = Z_OK;
        while (rc == Z_OK) {
            zs.next_out = buf;
            zs.avail_out = sizeof(buf);
            rc = inflate(&zs, Z_NO_FLUSH);
            size_t produced = sizeof(buf) - zs.avail_out;
            if (produced) emit(buf, produced);
            if (written > e.size) break;
        }
        inflateEnd(&zs);
        if (rc != Z_STREAM_END) {
            problem = "decompression failed (corrupt archive?)";
            return false;
        }
#else
        problem = "this build has no zlib, so deflate-compressed entries "
                  "cannot be unpacked (stored entries still work). "
                  "Install zlib and rebuild, or re-zip without compression";
        return false;
#endif
    }
    if (written != e.size) {
        problem = "extracted size does not match the archive directory";
        return false;
    }
    if (crc != e.crc) {
        problem = "checksum mismatch (corrupt archive?)";
        return false;
    }
    return out.good();
}

std::string shell_quote(const std::string& s) {
    if (s.find_first_of(" \t'\"$`\\") == std::string::npos) return s;
    std::string q = "'";
    for (char c : s) q += (c == '\'') ? "'\\''" : std::string(1, c);
    return q + "'";
}

std::string unsupported_guidance(const std::string& kind) {
    if (kind == "MSI package")
        return "This is a Windows Installer (MSI) package with no "
               "plain cabinet payload Longene-ng can unpack, and it "
               "will not run it. "
               "Ask the maker for the plain INF driver folder, or on a "
               "Windows PC (or disposable Windows VM) run "
               "'msiexec /a <file>.msi' to unpack it without installing, "
               "then copy the folder with the .inf/.sys files here and "
               "run 'longenectl install <folder>'.";
    if (kind == "WiX Burn installer")
        return "This is a WiX Burn bundle whose cabinet payload "
               "Longene-ng could not unpack. It will not run the "
               "installer. Ask the maker "
               "for the standalone MSI or INF driver folder, or unpack "
               "it on a Windows PC / disposable Windows VM (the bundle "
               "supports a layout/extract switch), then bring the "
               ".inf/.sys folder here.";
    if (kind == "NSIS installer")
        return "This is an NSIS installer Longene-ng could not unpack "
               "(LZMA/bzip2 payloads are not supported yet), and it "
               "will not run the installer. Ask "
               "the maker for the plain INF driver folder, or extract "
               "it in a disposable Windows/Wine setup and copy the "
               ".inf/.sys folder here.";
    if (kind == "Inno Setup installer")
        return "This is an Inno Setup installer Longene-ng could not "
               "unpack (LZMA payloads are not supported yet), and it "
               "will not run the "
               "installer. The 'innoextract' tool can unpack many Inno "
               "installers without running them; or ask the maker for "
               "the plain INF driver folder.";
    if (kind == "InstallShield installer")
        return "This is an InstallShield installer. Longene-ng cannot "
               "unpack InstallShield cabinets yet and will not run the "
               "installer. Ask the maker for the plain INF driver "
               "folder, or extract it in a disposable Windows/Wine "
               "setup and copy the .inf/.sys folder here.";
    return "Longene-ng cannot unpack this kind of file yet, and it "
           "will not run vendor installers. If the maker offers a ZIP "
           "or a plain INF driver folder, download that instead; ZIP "
           "payloads (including self-extracting ZIPs) extract with "
           "this same command.";
}


// ---- CAB extraction (WiX Burn containers, MSI-embedded cabinets) --
// Microsoft Cabinet format: folders of data blocks, MSZIP (deflate)
// or stored. Quantum/LZX cabinets get plain guidance, not a fake
// success. Nothing is executed.
struct CabFile {
    std::string name;
    std::vector<uint8_t> data;
};

bool inflate_raw(const uint8_t* in, size_t in_len,
                 const uint8_t* dict, size_t dict_len,
                 std::vector<uint8_t>& out, size_t expected) {
#ifdef LONGENE_HAVE_ZLIB
    out.assign(expected, 0);
    z_stream zs{};
    zs.next_in = const_cast<Bytef*>(in);
    zs.avail_in = static_cast<uInt>(in_len);
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(expected);
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return false;
    if (dict && dict_len)
        inflateSetDictionary(&zs, dict, static_cast<uInt>(dict_len));
    int rc = inflate(&zs, Z_FINISH);
    inflateEnd(&zs);
    return (rc == Z_STREAM_END || rc == Z_OK || rc == Z_BUF_ERROR) &&
           zs.total_out == expected;
#else
    (void)in; (void)in_len; (void)dict; (void)dict_len; (void)expected;
    out.clear();
    return false;
#endif
}

// Parse one cabinet at `base`; append its files (prefixed).
bool parse_cab(const std::vector<uint8_t>& bytes, size_t base,
               const std::string& prefix,
               std::vector<CabFile>& files, std::string& problem) {
    auto need = [&](size_t off, size_t len) {
        return base + off + len <= bytes.size();
    };
    if (!need(0, 36) || std::memcmp(&bytes[base], "MSCF", 4) != 0) {
        problem = "not a cabinet";
        return false;
    }
    uint32_t coff_files = rd32(bytes, base + 16);
    uint16_t c_folders = rd16(bytes, base + 26);
    uint16_t c_files = rd16(bytes, base + 28);
    uint16_t flags = rd16(bytes, base + 30);
    size_t off = 36;
    if (flags & 0x0004) off += 8;  // prev/next cabinet info sizes
    auto skip_string = [&]() {
        while (need(off, 1) && bytes[base + off] != 0) ++off;
        ++off;
    };
    if (flags & 0x0001) { skip_string(); skip_string(); }
    if (flags & 0x0002) { skip_string(); skip_string(); }
    struct Folder { uint32_t data_off; uint16_t blocks; uint16_t type; };
    std::vector<Folder> folders;
    for (uint16_t i = 0; i < c_folders; ++i) {
        if (!need(off, 8)) { problem = "truncated cabinet"; return false; }
        folders.push_back({rd32(bytes, base + off),
                           rd16(bytes, base + off + 4),
                           rd16(bytes, base + off + 6)});
        off += 8;
    }
    // Decompress each folder's stream.
    std::vector<std::vector<uint8_t>> streams(folders.size());
    for (size_t f = 0; f < folders.size(); ++f) {
        uint16_t type = folders[f].type & 0x000f;
        if (type == 2 || type == 3) {
            problem = type == 3
                ? "this cabinet uses LZX compression, which Longene-ng "
                  "cannot unpack yet"
                : "this cabinet uses Quantum compression, which "
                  "Longene-ng cannot unpack yet";
            return false;
        }
        size_t pos = folders[f].data_off;
        for (uint16_t b = 0; b < folders[f].blocks; ++b) {
            if (!need(pos, 8)) { problem = "truncated cabinet data"; return false; }
            uint16_t cb_data = rd16(bytes, base + pos + 4);
            uint16_t cb_uncomp = rd16(bytes, base + pos + 6);
            if (!need(pos + 8, cb_data)) {
                problem = "truncated cabinet data";
                return false;
            }
            const uint8_t* data = &bytes[base + pos + 8];
            if (type == 0) {
                streams[f].insert(streams[f].end(), data,
                                  data + std::min<size_t>(cb_data, cb_uncomp));
            } else {  // MSZIP
                if (cb_data < 2 || data[0] != 'C' || data[1] != 'K') {
                    problem = "corrupt MSZIP block";
                    return false;
                }
                std::vector<uint8_t> block;
                const uint8_t* dict = streams[f].empty()
                    ? nullptr
                    : streams[f].data() +
                          (streams[f].size() > 32768
                               ? streams[f].size() - 32768 : 0);
                size_t dict_len = std::min<size_t>(streams[f].size(), 32768);
                if (!inflate_raw(data + 2, cb_data - 2, dict, dict_len,
                                 block, cb_uncomp)) {
                    problem = "could not decompress a cabinet block";
                    return false;
                }
                streams[f].insert(streams[f].end(), block.begin(),
                                  block.end());
            }
            pos += 8 + cb_data;
        }
    }
    size_t foff = coff_files;
    for (uint16_t i = 0; i < c_files; ++i) {
        if (!need(foff, 16)) { problem = "truncated cabinet file list"; return false; }
        uint32_t size = rd32(bytes, base + foff);
        uint32_t start = rd32(bytes, base + foff + 4);
        uint16_t folder = rd16(bytes, base + foff + 8);
        size_t name_off = foff + 16;
        std::string name;
        while (need(name_off, 1) && bytes[base + name_off] != 0)
            name += static_cast<char>(bytes[base + name_off++]);
        foff = name_off + 1;
        if (folder >= streams.size() ||
            start + size > streams[folder].size()) {
            problem = "cabinet file runs past its folder data";
            return false;
        }
        bool is_dir = false;
        std::string safe = safe_entry_name(name, is_dir);
        if (safe.empty()) {
            problem = "unsafe file name in cabinet: '" + name + "'";
            return false;
        }
        CabFile file;
        file.name = prefix + safe;
        file.data.assign(streams[folder].begin() + start,
                         streams[folder].begin() + start + size);
        files.push_back(std::move(file));
    }
    return true;
}

bool write_cab_files(std::vector<CabFile> files,
                     const std::string& kind,
                     const std::string& out_dir,
                     const ExtractOptions& options,
                     ExtractResult& result) {
    result.supported = true;
    result.kind = kind;
    if (files.size() > options.max_entries) {
        result.explanation = "Refused: too many files in the cabinet.";
        return true;
    }
    uint64_t total = 0;
    for (const auto& f : files) {
        if (f.data.size() > options.max_entry_bytes) {
            result.explanation = "Refused: '" + f.name + "' is too large.";
            return true;
        }
        total += f.data.size();
        if (total > options.max_total_bytes) {
            result.explanation = "Refused: cabinet unpacks too large.";
            return true;
        }
    }
    {
        std::set<std::string> seen;
        for (const auto& f : files)
            if (!seen.insert(lower(f.name)).second) {
                result.explanation = "Refused: the payload contains '" +
                    f.name + "' twice. Nothing was written.";
                return true;
            }
    }
    std::error_code ec;
    fs::path out(out_dir);
    if (fs::is_directory(out, ec) && !fs::is_empty(out, ec) &&
        !options.force) {
        result.explanation =
            "Refused: the output folder already has files in it. "
            "Pick an empty folder with --out <dir>, or add --force.";
        return true;
    }
    for (const auto& f : files) {
        fs::path target = out / fs::path(f.name);
        fs::path walk = out;
        for (const auto& part : fs::path(f.name).parent_path()) {
            walk /= part;
            if (fs::is_symlink(walk, ec)) {
                result.explanation = "Refused: symbolic link in the "
                                     "output path. Nothing was written.";
                return true;
            }
        }
        if (fs::exists(target, ec) && !options.force) {
            result.explanation = "Refused: '" + target.string() +
                                 "' already exists. Nothing was written.";
            return true;
        }
    }
    fs::create_directories(out, ec);
    for (const auto& f : files) {
        fs::path target = out / fs::path(f.name);
        fs::create_directories(target.parent_path(), ec);
        std::ofstream file(target, std::ios::binary | std::ios::trunc);
        if (!file) {
            result.explanation = "Stopped at '" + f.name +
                                 "': cannot write it.";
            return true;
        }
        file.write(reinterpret_cast<const char*>(f.data.data()),
                   static_cast<std::streamsize>(f.data.size()));
        result.extracted_files.push_back(f.name);
    }
    result.ok = true;
    std::map<std::string, bool> inf_dirs;
    std::string nested;
    for (const auto& name : result.extracted_files) {
        if (ends_with_ci(name, ".inf"))
            inf_dirs[fs::path(name).parent_path().string()] = true;
        if (nested.empty() &&
            (ends_with_ci(name, ".msi") || ends_with_ci(name, ".exe") ||
             ends_with_ci(name, ".zip") || ends_with_ci(name, ".cab")))
            nested = name;
    }
    if (nested.empty()) {
        // Burn payloads often have no extension; sniff MSI/ZIP magic.
        for (const auto& f : files) {
            bool ole = f.data.size() >= 8 && f.data[0] == 0xd0 &&
                       f.data[1] == 0xcf && f.data[2] == 0x11 &&
                       f.data[3] == 0xe0;
            bool zip = f.data.size() >= 4 && f.data[0] == 'P' &&
                       f.data[1] == 'K';
            if (ole || zip) { nested = f.name; break; }
        }
    }
    for (const auto& [dir, _] : inf_dirs)
        result.driver_package_dirs.push_back(
            dir.empty() ? out_dir : (out / dir).string());
    std::string summary = "Extracted " +
        std::to_string(result.extracted_files.size()) +
        " file(s) from the cabinet payload to '" + out_dir +
        "' without running any vendor code.";
    if (!result.driver_package_dirs.empty()) {
        result.next_command =
            "longenectl install " +
            shell_quote(result.driver_package_dirs[0]);
        result.explanation = summary + " Next step:\n  " +
                             result.next_command;
    } else if (!nested.empty()) {
        result.next_command = "longenectl extract-installer " +
                              shell_quote((out / nested).string());
        result.explanation = summary +
            " It contained another installer. Next step:\n  " +
            result.next_command;
    } else {
        result.explanation = summary;
    }
    return true;
}


bool extract_cabs(const std::vector<uint8_t>& bytes,
                  const std::string& out_dir,
                  const ExtractOptions& options, ExtractResult& result) {
    std::vector<size_t> offsets;
    for (size_t i = 0; i + 4 <= bytes.size(); ++i)
        if (std::memcmp(&bytes[i], "MSCF", 4) == 0) offsets.push_back(i);
    if (offsets.empty()) return false;
    std::vector<CabFile> files;
    std::string problem;
    size_t cab_no = 0;
    for (size_t base : offsets) {
        std::vector<CabFile> cab_files;
        std::string one_problem;
        std::string prefix = offsets.size() > 1
            ? "cab" + std::to_string(++cab_no) + "/" : "";
        if (parse_cab(bytes, base, prefix, cab_files, one_problem))
            files.insert(files.end(),
                         std::make_move_iterator(cab_files.begin()),
                         std::make_move_iterator(cab_files.end()));
        else if (problem.empty())
            problem = one_problem;
    }
    if (files.empty()) {
        result.supported = false;
        result.explanation = "Nothing was extracted and nothing was "
                             "run. " + problem + ". " +
                             unsupported_guidance(result.kind);
        return true;  // handled (with guidance)
    }
    return write_cab_files(std::move(files),
                           "cabinet payload (WiX Burn / MSI-embedded CAB)",
                           out_dir, options, result);
}

// ---- MSI OLE/CFB extraction -------------------------------------
// An MSI is an OLE compound file; driver files live in embedded
// cabinet streams under hashed names (fil<hash>). The MSI database
// tables in the same file map those keys back to real file names
// and target folders: _StringPool/_StringData hold every string,
// _Columns describes each table, and File/Component/Directory say
// where each file belongs. Parse CFB (FAT + miniFAT + directory
// tree, root storage only -- language substorages such as "1049"
// are transforms, not the database), unpack cabinet streams with
// parse_cab above, then restore real names/paths when the tables
// parse cleanly. Anything unmapped keeps its cabinet name; a
// table that does not parse never blocks extraction.

// MSI stream-name encoding: pairs of characters from a 64-symbol
// alphabet pack into one UTF-16 unit (0x3800 + second*64 + first),
// a lone character is 0x4800 + index, and table streams carry a
// leading 0x4840 marker. "cab1.cab" and "_StringPool" both decode
// this way (verified against the real Guardant MSI).
std::string decode_msi_stream_name(const std::vector<uint16_t>& raw,
                                   bool& is_table) {
    static const char kAlphabet[] =
        "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz._";
    is_table = false;
    std::string out;
    for (uint16_t c : raw) {
        if (c >= 0x3800 && c < 0x4800) {
            uint16_t v = c - 0x3800;
            out += kAlphabet[v & 63];
            out += kAlphabet[v >> 6];
        } else if (c >= 0x4800 && c < 0x4840) {
            out += kAlphabet[c - 0x4800];
        } else if (c == 0x4840) {
            is_table = true;
        } else if (c < 128) {
            out += static_cast<char>(c);
        } else {
            out += '?';
        }
    }
    return out;
}

// "short|long" (optionally ":source" after) -> the long name.
std::string msi_long_name(const std::string& s) {
    std::string v = s.substr(0, s.find(':'));
    size_t bar = v.find('|');
    return bar == std::string::npos ? v : v.substr(bar + 1);
}

struct MsiColumn {
    int number = 0;
    std::string name;
    uint16_t type = 0;
};

// Parse the MSI tables we need and build cabinet-key -> relative
// target path ("Guardant/Drivers/grdkey.inf"). Empty map when the
// tables are missing or do not parse; extraction still proceeds.
std::map<std::string, std::string> msi_file_map(
    const std::map<std::string, std::vector<uint8_t>>& tables) {
    std::map<std::string, std::string> mapping;
    auto get = [&](const char* name) -> const std::vector<uint8_t>* {
        auto it = tables.find(name);
        return it == tables.end() ? nullptr : &it->second;
    };
    const auto* pool = get("_StringPool");
    const auto* data = get("_StringData");
    const auto* columns = get("_Columns");
    if (!pool || !data || !columns || pool->size() < 4) return mapping;
    // String pool: 4-byte header (codepage), then (length, refcount)
    // pairs; length 0 with a refcount means a following uint32 holds
    // the real length (the licence-text string). Index 0 is null.
    std::vector<std::string> strings(1);
    {
        size_t p = 4, off = 0;
        while (p + 4 <= pool->size()) {
            uint16_t len = rd16(*pool, p);
            uint16_t ref = rd16(*pool, p + 2);
            p += 4;
            uint32_t length = len;
            if (len == 0 && ref != 0) {
                if (p + 4 > pool->size()) return mapping;
                length = rd32(*pool, p);
                p += 4;
            }
            if (off + length > data->size()) return mapping;
            strings.emplace_back(
                reinterpret_cast<const char*>(data->data() + off),
                length);
            off += length;
            if (strings.size() > 1000000) return mapping;
        }
        if (off != data->size()) return mapping;
    }
    auto string_at = [&](uint32_t index) -> std::string {
        return index < strings.size() ? strings[index] : std::string();
    };
    // String references are 2 bytes, or 3 once the pool outgrows
    // 65535 strings. Try the plausible width first and require the
    // File table schema to appear before trusting either.
    for (int ref_width : (strings.size() > 65535
                              ? std::vector<int>{3, 2}
                              : std::vector<int>{2, 3})) {
        // _Columns has a fixed schema: Table(string), Number(int16),
        // Name(string), Type(int16), stored column by column.
        size_t row_width = 2 * static_cast<size_t>(ref_width) + 4;
        if (columns->size() % row_width != 0) continue;
        size_t rows = columns->size() / row_width;
        auto read_ref = [&](const std::vector<uint8_t>& raw,
                            size_t off) {
            uint32_t v = 0;
            for (int i = 0; i < ref_width; ++i)
                v |= static_cast<uint32_t>(raw[off + i]) << (8 * i);
            return v;
        };
        std::map<std::string, std::vector<MsiColumn>> schema;
        size_t base = 0;
        std::vector<uint32_t> table_refs(rows), name_refs(rows);
        std::vector<int> numbers(rows);
        std::vector<uint16_t> types(rows);
        for (size_t r = 0; r < rows; ++r)
            table_refs[r] = read_ref(*columns, base + r * ref_width);
        base += rows * ref_width;
        for (size_t r = 0; r < rows; ++r)
            numbers[r] = rd16(*columns, base + 2 * r) - 0x8000;
        base += 2 * rows;
        for (size_t r = 0; r < rows; ++r)
            name_refs[r] = read_ref(*columns, base + r * ref_width);
        base += rows * ref_width;
        for (size_t r = 0; r < rows; ++r)
            types[r] = rd16(*columns, base + 2 * r);
        for (size_t r = 0; r < rows; ++r)
            schema[string_at(table_refs[r])].push_back(
                {numbers[r], string_at(name_refs[r]), types[r]});
        auto has_column = [&](const char* table, const char* column) {
            auto it = schema.find(table);
            if (it == schema.end()) return false;
            for (const auto& c : it->second)
                if (c.name == column) return true;
            return false;
        };
        if (!has_column("File", "File") ||
            !has_column("File", "FileName") ||
            !has_column("Component", "Directory_") ||
            !has_column("Directory", "DefaultDir"))
            continue;
        // Generic table read: string columns only, by column name.
        // Column type bits 10-11: 3 = string, 2 = binary (both a
        // reference), 0/1 = integer whose width is the low byte.
        auto read_table = [&](const char* table) {
            std::vector<std::map<std::string, std::string>> out;
            const auto* raw = get(table);
            auto it = schema.find(table);
            if (!raw || it == schema.end()) return out;
            std::vector<MsiColumn> cols = it->second;
            std::sort(cols.begin(), cols.end(),
                      [](const MsiColumn& a, const MsiColumn& b) {
                          return a.number < b.number;
                      });
            std::vector<size_t> widths;
            size_t width = 0;
            for (const auto& c : cols) {
                int kind = (c.type >> 10) & 3;
                size_t w = (kind == 3 || kind == 2)
                               ? static_cast<size_t>(ref_width)
                               : (c.type & 0xff);
                if (w == 0 || w > 8) return out;
                widths.push_back(w);
                width += w;
            }
            if (width == 0 || raw->size() % width != 0) return out;
            size_t count = raw->size() / width;
            out.assign(count, {});
            size_t off = 0;
            for (size_t i = 0; i < cols.size(); ++i) {
                bool is_string = ((cols[i].type >> 10) & 3) == 3;
                for (size_t r = 0; r < count; ++r) {
                    if (is_string)
                        out[r][cols[i].name] =
                            string_at(read_ref(*raw, off));
                    off += widths[i];
                }
            }
            return out;
        };
        auto directories = read_table("Directory");
        auto components = read_table("Component");
        auto files = read_table("File");
        if (files.empty()) continue;
        std::map<std::string, std::pair<std::string, std::string>> dirs;
        for (const auto& row : directories)
            dirs[row.at("Directory")] = {row.at("Directory_Parent"),
                                         row.at("DefaultDir")};
        std::function<std::string(const std::string&, int)> dir_path =
            [&](const std::string& key, int depth) -> std::string {
            if (key.empty() || key == "TARGETDIR" || depth > 32)
                return "";
            auto it = dirs.find(key);
            if (it == dirs.end()) return "";
            std::string parent = dir_path(it->second.first, depth + 1);
            std::string own = msi_long_name(it->second.second);
            bool is_dir = false;
            std::string safe = (own == "." || own == "SourceDir")
                                   ? ""
                                   : safe_entry_name(own, is_dir);
            if (safe.empty()) return parent;
            return parent.empty() ? safe : parent + "/" + safe;
        };
        std::map<std::string, std::string> component_dir;
        for (const auto& row : components)
            component_dir[row.at("Component")] =
                dir_path(row.at("Directory_"), 0);
        std::set<std::string> used;
        for (const auto& row : files) {
            std::string key = row.at("File");
            std::string name = msi_long_name(row.at("FileName"));
            bool is_dir = false;
            std::string safe = safe_entry_name(name, is_dir);
            if (key.empty() || safe.empty() || is_dir) continue;
            std::string dir;
            auto cit = component_dir.find(row.at("Component_"));
            if (cit != component_dir.end()) dir = cit->second;
            std::string target = dir.empty() ? safe : dir + "/" + safe;
            if (!used.insert(lower(target)).second) continue;
            mapping[key] = target;
        }
        if (!mapping.empty()) return mapping;
    }
    return mapping;
}

bool extract_msi_ole(const std::vector<uint8_t>& bytes,
                     const std::string& out_dir,
                     const ExtractOptions& options,
                     ExtractResult& result) {
    static const uint8_t kMagic[8] = {0xd0, 0xcf, 0x11, 0xe0,
                                      0xa1, 0xb1, 0x1a, 0xe1};
    if (bytes.size() < 512 ||
        std::memcmp(bytes.data(), kMagic, 8) != 0)
        return false;
    auto fail = [&](const std::string& why) {
        result.supported = false;
        result.explanation = "Nothing was extracted and nothing was "
                             "run. " + why + " " +
                             unsupported_guidance(result.kind);
        return true;
    };
    uint16_t sector_shift = rd16(bytes, 30);
    uint16_t mini_shift = rd16(bytes, 32);
    if (sector_shift < 7 || sector_shift > 16 || mini_shift > 16)
        return fail("This MSI has an unusual sector size.");
    size_t sector_size = 1ull << sector_shift;
    size_t mini_size = 1ull << mini_shift;
    uint32_t first_dir = rd32(bytes, 48);
    uint32_t cutoff = rd32(bytes, 56);
    uint32_t first_minifat = rd32(bytes, 60);
    uint32_t first_difat = rd32(bytes, 68);
    const uint32_t kEnd = 0xfffffffe, kFree = 0xffffffff;
    auto sector_off = [&](uint32_t sector) {
        return (static_cast<size_t>(sector) + 1) * sector_size;
    };
    // FAT from DIFAT (header array + chain).
    std::vector<uint32_t> fat_sectors;
    for (int i = 0; i < 109; ++i) {
        uint32_t s = rd32(bytes, 76 + 4 * i);
        if (s != kFree) fat_sectors.push_back(s);
    }
    for (uint32_t s = first_difat; s < kEnd;) {
        size_t off = sector_off(s);
        if (off + sector_size > bytes.size()) break;
        size_t per = sector_size / 4 - 1;
        for (size_t i = 0; i < per; ++i) {
            uint32_t v = rd32(bytes, off + 4 * i);
            if (v != kFree) fat_sectors.push_back(v);
        }
        s = rd32(bytes, off + 4 * per);
    }
    std::vector<uint32_t> fat;
    for (uint32_t s : fat_sectors) {
        size_t off = sector_off(s);
        if (off + sector_size > bytes.size()) continue;
        for (size_t i = 0; i < sector_size / 4; ++i)
            fat.push_back(rd32(bytes, off + 4 * i));
    }
    if (fat.empty()) return fail("This MSI's allocation table is missing.");
    auto read_chain = [&](uint32_t start, uint64_t size,
                          const std::vector<uint32_t>& table,
                          size_t unit, const std::vector<uint8_t>* pool) {
        std::vector<uint8_t> out;
        std::set<uint32_t> seen;
        for (uint32_t s = start; s < kEnd && out.size() < size;) {
            if (!seen.insert(s).second) break;  // cycle guard
            size_t off = pool ? static_cast<size_t>(s) * unit
                              : sector_off(s);
            size_t avail = pool ? (off < pool->size()
                                       ? pool->size() - off : 0)
                                : (off < bytes.size()
                                       ? bytes.size() - off : 0);
            size_t take = std::min({unit, avail,
                                    static_cast<size_t>(size - out.size())});
            const uint8_t* src = pool ? pool->data() + off
                                      : bytes.data() + off;
            out.insert(out.end(), src, src + take);
            if (take < unit) break;
            if (s >= table.size()) break;
            s = table[s];
        }
        return out;
    };
    // Directory entries, with the red-black tree links so only the
    // root storage is read (substorages are language transforms).
    struct Entry {
        std::string name;
        bool is_table = false;
        uint8_t type = 0;
        uint32_t left = kFree, right = kFree, child = kFree;
        uint32_t start = 0;
        uint64_t size = 0;
    };
    std::vector<Entry> entries;
    {
        auto dir = read_chain(first_dir, 1ull << 26, fat, sector_size,
                              nullptr);
        for (size_t off = 0; off + 128 <= dir.size(); off += 128) {
            Entry e;
            uint16_t name_len = rd16(dir, off + 64);
            if (name_len >= 2 && name_len <= 64) {
                std::vector<uint16_t> raw;
                for (size_t i = 0; i + 2 < name_len; i += 2)
                    raw.push_back(rd16(dir, off + i));
                e.name = decode_msi_stream_name(raw, e.is_table);
            }
            e.type = dir[off + 66];
            e.left = rd32(dir, off + 68);
            e.right = rd32(dir, off + 72);
            e.child = rd32(dir, off + 76);
            e.start = rd32(dir, off + 116);
            e.size = rd32(dir, off + 120) |
                     (static_cast<uint64_t>(rd32(dir, off + 124)) << 32);
            entries.push_back(e);
        }
    }
    if (entries.empty()) return fail("This MSI has no readable streams.");
    std::vector<size_t> root_entries;
    for (size_t i = 0; i < entries.size(); ++i) {
        if (entries[i].type != 5) continue;
        std::set<uint32_t> seen;
        std::function<void(uint32_t)> walk = [&](uint32_t idx) {
            if (idx >= entries.size() || !seen.insert(idx).second)
                return;
            walk(entries[idx].left);
            root_entries.push_back(idx);
            walk(entries[idx].right);
        };
        walk(entries[i].child);
        break;
    }
    if (root_entries.empty())
        for (size_t i = 0; i < entries.size(); ++i)
            root_entries.push_back(i);
    // Mini stream (root entry) + miniFAT.
    std::vector<uint8_t> mini_stream;
    std::vector<uint32_t> minifat;
    for (const auto& e : entries)
        if (e.type == 5)
            mini_stream = read_chain(e.start, e.size, fat, sector_size,
                                     nullptr);
    {
        auto raw = read_chain(first_minifat, 1ull << 26, fat, sector_size,
                              nullptr);
        for (size_t i = 0; i + 4 <= raw.size(); i += 4)
            minifat.push_back(rd32(raw, i));
    }
    std::vector<CabFile> files;
    std::map<std::string, std::vector<uint8_t>> tables;
    std::string cab_problem;
    size_t cab_no = 0;
    for (size_t idx : root_entries) {
        const Entry& e = entries[idx];
        if (e.type != 2 || e.size == 0) continue;  // streams only
        bool wanted_table = e.is_table &&
            (e.name == "_StringPool" || e.name == "_StringData" ||
             e.name == "_Columns" || e.name == "File" ||
             e.name == "Component" || e.name == "Directory");
        if (!wanted_table && e.size > options.max_total_bytes &&
            e.name.find(".cab") == std::string::npos)
            continue;
        std::vector<uint8_t> data =
            e.size >= cutoff
                ? read_chain(e.start, e.size, fat, sector_size, nullptr)
                : read_chain(e.start, e.size, minifat, mini_size,
                             &mini_stream);
        if (wanted_table) {
            tables[e.name] = data;
            continue;
        }
        if (data.size() < 4 || std::memcmp(data.data(), "MSCF", 4) != 0)
            continue;
        std::vector<CabFile> cab_files;
        std::string problem;
        std::string prefix = "cab" + std::to_string(++cab_no) + "/";
        if (parse_cab(data, 0, prefix, cab_files, problem))
            files.insert(files.end(),
                         std::make_move_iterator(cab_files.begin()),
                         std::make_move_iterator(cab_files.end()));
        else if (cab_problem.empty())
            cab_problem = problem;
    }
    if (files.empty())
        return fail(cab_problem.empty()
                        ? "No embedded cabinet was found in this MSI."
                        : cab_problem + ".");
    // Restore real file names and target folders from the tables.
    auto mapping = msi_file_map(tables);
    size_t renamed = 0;
    std::string example;
    for (auto& f : files) {
        std::string key = f.name;
        size_t slash = key.find_last_of('/');
        std::string prefix =
            slash == std::string::npos ? "" : key.substr(0, slash + 1);
        if (slash != std::string::npos) key = key.substr(slash + 1);
        auto it = mapping.find(key);
        if (it == mapping.end()) continue;
        f.name = prefix + it->second;
        ++renamed;
        if (example.empty()) example = it->second;
    }
    // Single cabinet: drop the cab1/ prefix for a cleaner result.
    if (cab_no == 1)
        for (auto& f : files)
            if (f.name.starts_with("cab1/")) f.name = f.name.substr(5);
    bool done = write_cab_files(
        std::move(files),
        renamed ? "MSI package (embedded cabinet, names restored)"
                : "MSI package (embedded cabinet)",
        out_dir, options, result);
    if (done && result.ok && renamed) {
        result.explanation +=
            "\nReal file names and folders were restored from the "
            "MSI's own tables for " + std::to_string(renamed) +
            " file(s) (for example " + example + ").";
    }
    return done;
}

// ---- NSIS extraction -------------------------------------------
// NSIS payload: firstheader (0xDEADBEEF + "NullsoftInst"), a
// compressed header block, then data blocks (int32 size, high bit
// = deflate-compressed). File names live in header instructions;
// payload files are restored with sniffed extensions instead.
// LZMA/bzip2/solid-LZMA payloads get plain guidance.
bool inflate_unknown(const uint8_t* in, size_t in_len,
                     std::vector<uint8_t>& out) {
#ifdef LONGENE_HAVE_ZLIB
    out.clear();
    z_stream zs{};
    zs.next_in = const_cast<Bytef*>(in);
    zs.avail_in = static_cast<uInt>(in_len);
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return false;
    uint8_t chunk[65536];
    int rc = Z_OK;
    while (rc == Z_OK) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        rc = inflate(&zs, Z_NO_FLUSH);
        out.insert(out.end(), chunk, chunk + (sizeof(chunk) - zs.avail_out));
        if (out.size() > (512ull << 20)) { inflateEnd(&zs); return false; }
    }
    inflateEnd(&zs);
    return rc == Z_STREAM_END && !out.empty();
#else
    (void)in; (void)in_len; out.clear(); return false;
#endif
}

std::string sniff_extension(const std::vector<uint8_t>& data) {
    if (data.size() >= 2 && data[0] == 'M' && data[1] == 'Z')
        return ".exe";
    if (data.size() >= 4 && std::memcmp(data.data(), "PK\x03\x04", 4) == 0)
        return ".zip";
    if (data.size() >= 4 && std::memcmp(data.data(), "MSCF", 4) == 0)
        return ".cab";
    static const uint8_t kOle[4] = {0xd0, 0xcf, 0x11, 0xe0};
    if (data.size() >= 4 && std::memcmp(data.data(), kOle, 4) == 0)
        return ".msi";
    std::string head(data.begin(),
                     data.begin() + std::min<size_t>(data.size(), 4096));
    if (contains_ci(head, "[version]") && contains_ci(head, "signature"))
        return ".inf";
    if (contains_ci(head, "<?xml")) return ".xml";
    return ".bin";
}

bool parse_nsis_blocks(const uint8_t* data, size_t size,
                       std::vector<CabFile>& files) {
    size_t off = 0;
    while (off + 4 <= size && files.size() < 4096) {
        uint32_t raw = data[off] | (data[off + 1] << 8) |
                       (data[off + 2] << 16) |
                       (static_cast<uint32_t>(data[off + 3]) << 24);
        bool compressed = (raw & 0x80000000u) != 0;
        uint32_t block = raw & 0x7fffffffu;
        off += 4;
        if (block == 0 || off + block > size) break;
        std::vector<uint8_t> content;
        if (compressed) {
            if (!inflate_unknown(data + off, block, content)) break;
        } else {
            content.assign(data + off, data + off + block);
        }
        off += block;
        if (content.empty()) continue;
        CabFile file;
        file.name = "payload/file" + std::to_string(files.size() + 1) +
                    sniff_extension(content);
        file.data = std::move(content);
        files.push_back(std::move(file));
    }
    return !files.empty();
}

bool extract_nsis(const std::vector<uint8_t>& bytes,
                  const std::string& out_dir,
                  const ExtractOptions& options, ExtractResult& result) {
    size_t start = std::string::npos;
    for (size_t i = 8; i + 12 <= bytes.size(); ++i)
        if (std::memcmp(&bytes[i], "NullsoftInst", 12) == 0 &&
            rd32(bytes, i - 4) == 0xdeadbeefu) {
            start = i - 8;
            break;
        }
    if (start == std::string::npos) return false;
    auto fail = [&](const std::string& why) {
        result.supported = false;
        result.explanation = "Nothing was extracted and nothing was "
                             "run. " + why + " " +
                             unsupported_guidance(result.kind);
        return true;
    };
    if (start + 28 > bytes.size())
        return fail("This NSIS header is truncated.");
    uint32_t header_len = rd32(bytes, start + 20);
    size_t off = start + 28;
    if (off + 4 > bytes.size()) return fail("This NSIS header is truncated.");
    uint32_t raw = rd32(bytes, off);
    uint32_t header_block = raw & 0x7fffffffu;
    off += 4;
    if (off + header_block > bytes.size())
        return fail("This NSIS header block is truncated.");
    if (raw & 0x80000000u) {
        std::vector<uint8_t> header;
        if (!inflate_unknown(&bytes[off], header_block, header) ||
            header.size() != header_len)
            return fail("This NSIS installer uses LZMA/bzip2 "
                        "compression Longene-ng cannot unpack yet.");
    }
    off += header_block;
    std::vector<CabFile> files;
    if (!parse_nsis_blocks(&bytes[off], bytes.size() - off, files)) {
        // Solid compression: whole rest is one deflate stream of blocks.
        std::vector<uint8_t> solid;
        if (inflate_unknown(&bytes[off], bytes.size() - off, solid))
            parse_nsis_blocks(solid.data(), solid.size(), files);
    }
    if (files.empty())
        return fail("No NSIS payload blocks could be unpacked "
                    "(LZMA/bzip2 payloads are not supported yet).");
    return write_cab_files(std::move(files), "NSIS installer payload",
                           out_dir, options, result);
}

// ---- Inno Setup extraction -------------------------------------
// Inno payloads are compressed blocks (zlib or LZMA) after the
// setup header. Without running vendor code, scan for zlib
// streams, inflate each candidate, and keep real payloads with
// sniffed extensions. LZMA payloads get plain guidance.
bool extract_inno(const std::vector<uint8_t>& bytes,
                  const std::string& out_dir,
                  const ExtractOptions& options, ExtractResult& result) {
    std::string all(bytes.begin(), bytes.end());
    if (!contains_ci(all, "Inno Setup")) return false;
    std::vector<CabFile> files;
    for (size_t i = 0; i + 2 < bytes.size() && files.size() < 512; ++i) {
        // zlib header: CMF 0x78, FLG check bits valid.
        if (bytes[i] != 0x78) continue;
        uint16_t header = (bytes[i] << 8) | bytes[i + 1];
        if (header % 31 != 0) continue;
        std::vector<uint8_t> content;
        // Raw deflate starts after the 2-byte zlib header.
        if (!inflate_unknown(&bytes[i + 2], bytes.size() - i - 2,
                             content))
            continue;
        if (content.size() < 16) continue;
        CabFile file;
        file.name = "payload/file" + std::to_string(files.size() + 1) +
                    sniff_extension(content);
        file.data = std::move(content);
        files.push_back(std::move(file));
        i += 64;  // skip past this stream's start
    }
    if (files.empty()) {
        result.supported = false;
        result.explanation =
            "Nothing was extracted and nothing was run. This Inno "
            "Setup installer uses LZMA compression Longene-ng "
            "cannot unpack yet. " +
            unsupported_guidance(result.kind);
        return true;
    }
    return write_cab_files(std::move(files), "Inno Setup payload",
                           out_dir, options, result);
}

// ---- PE .rsrc embedded driver extraction -----------------------
// Many vendor driver setup EXEs (e.g. MARX CBUSetup.exe) embed their
// .inf/.sys/.cat/.dll files directly as PE resources under custom types
// like "FILE" or RT_RCDATA (10). Walking the PE resource directory
// unpacks those driver files with zero vendor code execution.
std::string sanitize_rsrc_label(const std::string& raw) {
    std::string out;
    for (char c : raw) {
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' ||
            c == '-' || c == '.')
            out.push_back(c);
        else
            out.push_back('_');
    }
    if (out.empty()) out = "resource";
    return out;
}

std::string sniff_driver_resource_ext(const std::vector<uint8_t>& data,
                                      const std::string& label_lower) {
    if (data.size() >= 64 && data[0] == 'M' && data[1] == 'Z') {
        auto pe = parse_pe(data);
        if (pe.ok) {
            if (pe.info.subsystem == 1) return ".sys";
            if (pe.info.is_dll) return ".dll";
            return ".exe";
        }
    }
    if (data.size() >= 4 && std::memcmp(data.data(), "PK\x03\x04", 4) == 0)
        return ".zip";
    if (data.size() >= 4 && std::memcmp(data.data(), "MSCF", 4) == 0)
        return ".cab";
    static const uint8_t kOle[4] = {0xd0, 0xcf, 0x11, 0xe0};
    if (data.size() >= 4 && std::memcmp(data.data(), kOle, 4) == 0)
        return ".msi";
    if (data.size() >= 4 && data[0] == 0x30 && data[1] == 0x82 &&
        label_lower.find("cat") != std::string::npos)
        return ".cat";
    std::string head(data.begin(),
                     data.begin() + std::min<size_t>(data.size(), 4096));
    if (contains_ci(head, "[version]") && contains_ci(head, "signature"))
        return ".inf";
    if (label_lower.find("cat") != std::string::npos && data.size() >= 4 &&
        data[0] == 0x30 && data[1] == 0x82)
        return ".cat";
    return "";
}

bool extract_pe_resources(const std::vector<uint8_t>& bytes,
                          const std::string& out_dir,
                          const ExtractOptions& options,
                          ExtractResult& result) {
    if (bytes.size() < 0x100 || bytes[0] != 'M' || bytes[1] != 'Z')
        return false;
    uint32_t pe_off = rd32(bytes, 0x3c);
    if (pe_off + 24 > bytes.size() ||
        std::memcmp(&bytes[pe_off], "PE\0\0", 4) != 0)
        return false;
    size_t coff = static_cast<size_t>(pe_off) + 4;
    uint16_t num_sec = rd16(bytes, coff + 2);
    uint16_t opt_sz = rd16(bytes, coff + 16);
    size_t opt = coff + 20;
    if (opt + opt_sz > bytes.size() || opt_sz < 96 || num_sec == 0 ||
        num_sec > 96)
        return false;
    uint16_t magic = rd16(bytes, opt);
    bool pe32_plus = (magic == 0x20b);
    if (!pe32_plus && magic != 0x10b) return false;
    size_t dd = opt + (pe32_plus ? 112 : 96);
    if (dd + 24 > bytes.size()) return false;
    uint32_t rsrc_rva = rd32(bytes, dd + 16);
    uint32_t rsrc_sz = rd32(bytes, dd + 20);
    if (rsrc_rva == 0 || rsrc_sz < 16) return false;

    struct PeSec { uint32_t va, span, rptr, rsz; };
    std::vector<PeSec> secs;
    size_t sec_base = opt + opt_sz;
    for (uint16_t i = 0; i < num_sec; ++i) {
        size_t s = sec_base + static_cast<size_t>(i) * 40;
        if (s + 40 > bytes.size()) return false;
        uint32_t vsz = rd32(bytes, s + 8);
        uint32_t va = rd32(bytes, s + 12);
        uint32_t rsz = rd32(bytes, s + 16);
        uint32_t rptr = rd32(bytes, s + 20);
        secs.push_back({va, std::max(vsz, rsz), rptr, rsz});
    }
    auto rva_to_off = [&](uint32_t rva, size_t need) -> std::optional<size_t> {
        for (const auto& sec : secs) {
            if (rva >= sec.va && rva < sec.va + sec.span) {
                size_t delta = rva - sec.va;
                if (delta + need <= sec.rsz && sec.rptr + delta + need <= bytes.size())
                    return static_cast<size_t>(sec.rptr) + delta;
                return std::nullopt;
            }
        }
        return std::nullopt;
    };
    auto rsrc_off_opt = rva_to_off(rsrc_rva, 16);
    if (!rsrc_off_opt) return false;
    const size_t rsrc_base = *rsrc_off_opt;

    auto read_res_name = [&](uint32_t name_or_id) -> std::string {
        if ((name_or_id & 0x80000000u) == 0) return std::to_string(name_or_id);
        size_t off = rsrc_base + (name_or_id & 0x7fffffffu);
        if (off + 2 > bytes.size()) return "";
        uint16_t len = rd16(bytes, off);
        if (len > 128 || off + 2 + static_cast<size_t>(len) * 2 > bytes.size())
            return "";
        std::string s;
        for (uint16_t i = 0; i < len; ++i) {
            uint16_t ch = rd16(bytes, off + 2 + static_cast<size_t>(i) * 2);
            s.push_back(ch >= 0x20 && ch < 0x7f ? static_cast<char>(ch) : '_');
        }
        return s;
    };

    std::vector<CabFile> files;
    std::set<std::string> used_names;
    bool has_inf = false, has_sys = false;

    std::function<void(size_t, int, const std::string&, const std::string&)> walk =
        [&](size_t dir_off, int depth, const std::string& type_lbl,
            const std::string& name_lbl) {
            if (depth > 3 || dir_off + 16 > bytes.size() || files.size() >= 512)
                return;
            uint16_t nn = rd16(bytes, dir_off + 12);
            uint16_t nid = rd16(bytes, dir_off + 14);
            size_t total = static_cast<size_t>(nn) + nid;
            if (total > 1024 || dir_off + 16 + total * 8 > bytes.size()) return;
            for (size_t i = 0; i < total && files.size() < 512; ++i) {
                size_t e = dir_off + 16 + i * 8;
                uint32_t id = rd32(bytes, e);
                uint32_t sub = rd32(bytes, e + 4);
                std::string lbl = read_res_name(id);
                if (depth == 0) {
                    // Only inspect RT_RCDATA (10) or named resource types (e.g. FILE).
                    bool named = (id & 0x80000000u) != 0;
                    if (!named && id != 10) continue;
                    if (sub & 0x80000000u)
                        walk(rsrc_base + (sub & 0x7fffffffu), 1, lbl, "");
                } else if (depth == 1) {
                    if (sub & 0x80000000u)
                        walk(rsrc_base + (sub & 0x7fffffffu), 2, type_lbl, lbl);
                } else if ((sub & 0x80000000u) == 0) {
                    size_t data_entry = rsrc_base + sub;
                    if (data_entry + 16 > bytes.size()) continue;
                    uint32_t data_rva = rd32(bytes, data_entry);
                    uint32_t data_sz = rd32(bytes, data_entry + 4);
                    if (data_sz < 64 || data_sz > options.max_entry_bytes)
                        continue;
                    auto foff = rva_to_off(data_rva, data_sz);
                    if (!foff) continue;
                    std::vector<uint8_t> content(
                        bytes.begin() + static_cast<long>(*foff),
                        bytes.begin() + static_cast<long>(*foff + data_sz));
                    std::string clean_lbl = sanitize_rsrc_label(
                        name_lbl.empty() ? lbl : name_lbl);
                    std::string ext =
                        sniff_driver_resource_ext(content, lower(clean_lbl));
                    if (ext.empty()) continue;
                    if (ext == ".inf") has_inf = true;
                    if (ext == ".sys") has_sys = true;
                    std::string base_name = clean_lbl;
                    if (!ends_with_ci(base_name, ext)) base_name += ext;
                    std::string subdir =
                        (ext == ".inf" || ext == ".sys" || ext == ".cat")
                            ? "drivers/"
                            : "payload/";
                    std::string rel = subdir + base_name;
                    int suffix = 1;
                    while (!used_names.insert(lower(rel)).second) {
                        rel = subdir + clean_lbl + "_" +
                              std::to_string(++suffix) + ext;
                    }
                    files.push_back({std::move(rel), std::move(content)});
                }
            }
        };
    walk(rsrc_base, 0, "", "");
    if (files.empty() || (!has_inf && !has_sys)) return false;
    return write_cab_files(std::move(files),
                           "Windows installer (PE embedded driver resources)",
                           out_dir, options, result);
}

std::string find_tool_on_path(const char* prog) {
    const char* raw = std::getenv("PATH");
    if (!raw || !*raw) return "";
    std::string p(raw);
    size_t start = 0;
    while (start <= p.size()) {
        size_t colon = p.find(':', start);
        std::string dir =
            p.substr(start, colon == std::string::npos ? std::string::npos
                                                       : colon - start);
        if (!dir.empty()) {
            fs::path cand = fs::path(dir) / prog;
            if (::access(cand.c_str(), X_OK) == 0) return cand.string();
        }
        if (colon == std::string::npos) break;
        start = colon + 1;
    }
    return "";
}

bool run_unpacker_argv(const std::vector<std::string>& argv) {
    if (argv.empty()) return false;
    pid_t pid = ::fork();
    if (pid < 0) return false;
    if (pid == 0) {
        int devnull = ::open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            ::dup2(devnull, STDOUT_FILENO);
            ::dup2(devnull, STDERR_FILENO);
            ::close(devnull);
        }
        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
        cargv.push_back(nullptr);
        ::execvp(cargv[0], cargv.data());
        ::_exit(127);
    }
    int st = 0;
    ::waitpid(pid, &st, 0);
    return WIFEXITED(st) && WEXITSTATUS(st) == 0;
}

// Safe read-only fallback unpacker for LZX CAB, LZMA NSIS, 7z SFX, and Inno
// installers when built-in pure-C++ parsers cannot decompress a stream.
// Runs host archivers (7z / cabextract / innoextract) via fork/execvp into a
// private staging directory and sanitizes every output path before copying.
bool extract_via_safe_tools(const std::vector<uint8_t>& bytes,
                            const std::string& kind,
                            const std::string& out_dir,
                            const ExtractOptions& options,
                            ExtractResult& result) {
    if (bytes.size() < 64) return false;
    bool looks_7z = std::memcmp(bytes.data(), "7z\xbc\xaf'\x1c", 6) == 0;
    bool looks_cab = std::memcmp(bytes.data(), "MSCF", 4) == 0;
    bool looks_pe = bytes[0] == 'M' && bytes[1] == 'Z';
    if (!looks_7z && !looks_cab && !looks_pe) return false;

    std::string tool_7z = find_tool_on_path("7z");
    std::string tool_cab = find_tool_on_path("cabextract");
    std::string tool_inno = find_tool_on_path("innoextract");
    if (tool_7z.empty() && tool_cab.empty() && tool_inno.empty()) return false;

    std::error_code ec;
    fs::path tmp_root = fs::temp_directory_path() /
                        ("plugwine-unpack-" + std::to_string(::getpid()));
    fs::remove_all(tmp_root, ec);
    fs::path stage = tmp_root / "stage";
    fs::create_directories(stage, ec);
    fs::path src_file = tmp_root / "input.bin";
    {
        std::ofstream sf(src_file, std::ios::binary | std::ios::trunc);
        if (!sf) { fs::remove_all(tmp_root, ec); return false; }
        sf.write(reinterpret_cast<const char*>(bytes.data()),
                 static_cast<std::streamsize>(bytes.size()));
    }

    bool ok = false;
    if (looks_cab && !tool_cab.empty())
        ok = run_unpacker_argv({tool_cab, "-q", "-d", stage.string(), src_file.string()});
    if (!ok && kind.find("Inno") != std::string::npos && !tool_inno.empty())
        ok = run_unpacker_argv({tool_inno, "-s", "-d", stage.string(), src_file.string()});
    if (!ok && !tool_7z.empty())
        ok = run_unpacker_argv({tool_7z, "x", "-y", "-bd", "-o" + stage.string(), src_file.string()});

    std::vector<CabFile> collected;
    uint64_t total_bytes = 0;
    if (ok) {
        for (const auto& entry : fs::recursive_directory_iterator(stage, ec)) {
            if (entry.is_symlink(ec) || !entry.is_regular_file(ec)) continue;
            auto rel = fs::relative(entry.path(), stage, ec).generic_string();
            bool is_dir = false;
            std::string safe = safe_entry_name(rel, is_dir);
            if (safe.empty() || is_dir) continue;
            auto sz = entry.file_size(ec);
            if (ec || sz > options.max_entry_bytes ||
                total_bytes + sz > options.max_total_bytes ||
                collected.size() >= options.max_entries)
                continue;
            std::ifstream in(entry.path(), std::ios::binary);
            if (!in) continue;
            std::vector<uint8_t> data((std::istreambuf_iterator<char>(in)),
                                      std::istreambuf_iterator<char>());
            total_bytes += data.size();
            collected.push_back({std::move(safe), std::move(data)});
        }
    }
    fs::remove_all(tmp_root, ec);
    if (collected.empty()) return false;
    return write_cab_files(std::move(collected),
                           kind + " (unpacked safely without running vendor code)",
                           out_dir, options, result);
}

}  // namespace

ExtractResult extract_installer(const std::vector<uint8_t>& bytes,
                                const std::string& filename,
                                const std::string& out_dir,
                                const ExtractOptions& options) {
    ExtractResult result;
    result.out_dir = out_dir;
    auto report = analyze_installer(bytes, filename);
    result.kind = report.kind;

    std::vector<ZipEntry> entries;
    std::string problem;
    if (!parse_zip(bytes, entries, problem)) {
        if (extract_msi_ole(bytes, out_dir, options, result))
            return result;
        if (extract_nsis(bytes, out_dir, options, result)) return result;
        if (extract_inno(bytes, out_dir, options, result)) return result;
        if (extract_cabs(bytes, out_dir, options, result)) return result;
        if (extract_pe_resources(bytes, out_dir, options, result))
            return result;
        if (extract_via_safe_tools(bytes, report.kind, out_dir, options, result))
            return result;
        result.supported = false;
        result.explanation =
            "Nothing was extracted and nothing was run. " +
            unsupported_guidance(report.kind) +
            " (Detail: " + problem + ".)";
        return result;
    }
    result.supported = true;
    result.kind = (bytes.size() >= 4 && bytes[0] == 'P' && bytes[1] == 'K')
                      ? "ZIP archive"
                      : "self-extracting ZIP (embedded in a Windows program)";

    // Caps first: a hostile archive gets refused before any write.
    if (entries.size() > options.max_entries) {
        result.explanation = "Refused: the archive has " +
            std::to_string(entries.size()) + " entries, over the safety "
            "limit of " + std::to_string(options.max_entries) +
            ". Nothing was written.";
        return result;
    }
    uint64_t total = 0;
    std::set<std::string> seen_names;
    for (const auto& e : entries) {
        if (e.is_dir) continue;
        if (!seen_names.insert(lower(e.name)).second) {
            result.rejected_entries.push_back(e.name);
            result.explanation = "Refused: the archive contains '" + e.name +
                "' twice. Nothing was written.";
            return result;
        }
        if (e.size > options.max_entry_bytes) {
            result.explanation = "Refused: '" + e.name + "' would unpack to " +
                std::to_string(e.size) + " bytes, over the per-file safety "
                "limit. Nothing was written.";
            return result;
        }
        total += e.size;
        if (total > options.max_total_bytes) {
            result.explanation = "Refused: the archive would unpack to more "
                "than the safety limit of " +
                std::to_string(options.max_total_bytes) +
                " bytes in total. Nothing was written.";
            return result;
        }
    }

    // Output folder: fresh/empty, or --force. Never overwrite quietly,
    // and never follow a symlinked folder inside it to outside.
    std::error_code ec;
    fs::path out(out_dir);
    if (fs::exists(out, ec) && !fs::is_directory(out, ec)) {
        result.explanation = "Refused: '" + out_dir +
            "' exists and is not a folder. Nothing was written.";
        return result;
    }
    if (fs::is_directory(out, ec) && !fs::is_empty(out, ec) && !options.force) {
        result.explanation = "Refused: the output folder '" + out_dir +
            "' already has files in it, and Longene-ng will not "
            "overwrite them. Pick an empty folder with --out <dir>, or "
            "add --force if replacing those files is really what you want.";
        return result;
    }
    for (const auto& e : entries) {
        if (e.is_dir) continue;
        fs::path target = out / fs::path(e.name);
        // No symlinked component between out_dir and the target.
        fs::path walk = out;
        for (const auto& part : fs::path(e.name).parent_path()) {
            walk /= part;
            if (fs::is_symlink(walk, ec)) {
                result.explanation = "Refused: '" + walk.string() +
                    "' is a symbolic link, so writing through it could "
                    "land outside the output folder. Nothing was written.";
                return result;
            }
        }
        if (fs::is_symlink(target, ec) ||
            (fs::exists(target, ec) && !fs::is_regular_file(target, ec))) {
            result.explanation = "Refused: '" + target.string() +
                "' already exists and is not a plain file. "
                "Nothing was written.";
            return result;
        }
        if (fs::exists(target, ec) && !options.force) {
            result.explanation = "Refused: '" + target.string() +
                "' already exists and will not be overwritten. "
                "Use --out <empty folder> or --force.";
            return result;
        }
    }

    fs::create_directories(out, ec);
    if (ec) {
        result.explanation = "Could not create the output folder '" +
            out_dir + "': " + ec.message();
        return result;
    }

    for (const auto& e : entries) {
        fs::path target = out / fs::path(e.name);
        if (e.is_dir) {
            fs::create_directories(target, ec);
            continue;
        }
        // Local header: find where this entry's data really starts.
        size_t lo = e.local_offset;
        if (lo + 30 > bytes.size() ||
            std::memcmp(&bytes[lo], "PK\x03\x04", 4) != 0) {
            result.explanation = "Stopped at '" + e.name +
                "': its data header is missing (corrupt archive?). "
                "Files already extracted were left in '" + out_dir + "'.";
            return result;
        }
        size_t data_off = lo + 30 + rd16(bytes, lo + 26) + rd16(bytes, lo + 28);
        if (data_off > bytes.size() || e.comp_size > bytes.size() - data_off) {
            result.explanation = "Stopped at '" + e.name +
                "': its data runs past the end of the file (corrupt "
                "archive?). Files already extracted were left in '" +
                out_dir + "'.";
            return result;
        }
        fs::create_directories(target.parent_path(), ec);
        std::ofstream file(target, std::ios::binary | std::ios::trunc);
        if (!file) {
            result.explanation = "Stopped at '" + e.name +
                "': cannot write '" + target.string() + "'.";
            return result;
        }
        std::string why;
        if (!inflate_entry(e, &bytes[data_off], file, why)) {
            file.close();
            fs::remove(target, ec);
            result.explanation = "Stopped at '" + e.name + "': " + why +
                ". The partial file was removed; files already "
                "extracted were left in '" + out_dir + "'.";
            return result;
        }
        file.close();
        result.extracted_files.push_back(e.name);
        // Auto-expand Microsoft SZDD compressed driver files (.sy_ -> .sys).
        if (ends_with_ci(e.name, ".sy_")) {
            std::ifstream sin(target, std::ios::binary);
            std::vector<uint8_t> raw((std::istreambuf_iterator<char>(sin)),
                                     std::istreambuf_iterator<char>());
            if (raw.size() >= 14 &&
                std::memcmp(raw.data(), "SZDD\x88\xf0'3", 8) == 0 &&
                raw[8] == 'A') {
                uint32_t out_len = rd32(raw, 10);
                if (out_len > 0 && out_len <= 32u * 1024 * 1024) {
                    std::vector<uint8_t> ring(4096, 0x20);
                    size_t rpos = 4096 - 16;
                    std::vector<uint8_t> dec;
                    dec.reserve(out_len);
                    size_t si = 14;
                    while (si < raw.size() && dec.size() < out_len) {
                        uint8_t ctrl = raw[si++];
                        for (int bit = 0; bit < 8 && si < raw.size() && dec.size() < out_len; ++bit) {
                            if (ctrl & (1u << bit)) {
                                uint8_t b = raw[si++];
                                dec.push_back(b);
                                ring[rpos] = b;
                                rpos = (rpos + 1) & 4095u;
                            } else {
                                if (si + 1 >= raw.size()) break;
                                uint8_t lo = raw[si++];
                                uint8_t hi = raw[si++];
                                size_t off = lo | (static_cast<size_t>(hi & 0xf0u) << 4);
                                size_t len = static_cast<size_t>(hi & 0x0fu) + 3;
                                for (size_t k = 0; k < len && dec.size() < out_len; ++k) {
                                    uint8_t b = ring[(off + k) & 4095u];
                                    dec.push_back(b);
                                    ring[rpos] = b;
                                    rpos = (rpos + 1) & 4095u;
                                }
                            }
                        }
                    }
                    if (dec.size() == out_len) {
                        std::string sys_name = e.name.substr(0, e.name.size() - 1) + "s";
                        fs::path sys_target = out / fs::path(sys_name);
                        std::ofstream sout(sys_target, std::ios::binary | std::ios::trunc);
                        if (sout) {
                            sout.write(reinterpret_cast<const char*>(dec.data()),
                                       static_cast<std::streamsize>(dec.size()));
                            result.extracted_files.push_back(sys_name);
                        }
                    }
                }
            }
        }
    }

    result.ok = true;
    // Which folders hold an INF driver package (INF + .sys together)?
    std::map<std::string, std::pair<bool, bool>> by_dir;
    std::vector<std::string> nested;
    for (const auto& name : result.extracted_files) {
        std::string dir = fs::path(name).parent_path().string();
        if (ends_with_ci(name, ".inf")) by_dir[dir].first = true;
        if (ends_with_ci(name, ".sys")) by_dir[dir].second = true;
        if (ends_with_ci(name, ".zip") || ends_with_ci(name, ".exe") ||
            ends_with_ci(name, ".msi") || ends_with_ci(name, ".msm"))
            nested.push_back(name);
    }
    for (const auto& [dir, flags] : by_dir)
        if (flags.first)
            result.driver_package_dirs.push_back(
                dir.empty() ? out_dir : (out / dir).string());

    std::string summary = "Extracted " +
        std::to_string(result.extracted_files.size()) + " file(s) to '" +
        out_dir + "' without running any vendor code.";
    if (!result.driver_package_dirs.empty()) {
        result.next_command =
            "longenectl install " + shell_quote(result.driver_package_dirs[0]);
        result.explanation = summary + " Found " +
            std::to_string(result.driver_package_dirs.size()) +
            " INF driver package folder(s). Next step:\n  " +
            result.next_command +
            "\nThat hash-pins the driver so the hosted-driver path can "
            "use it with the real dongle plugged in.";
        if (result.driver_package_dirs.size() > 1) {
            result.explanation += "\nOther driver folders found:";
            for (size_t i = 1; i < result.driver_package_dirs.size(); ++i)
                result.explanation += "\n  longenectl install " +
                                      shell_quote(result.driver_package_dirs[i]);
        }
    } else if (!nested.empty()) {
        result.next_command = "longenectl extract-installer " +
            shell_quote((out / nested[0]).string());
        result.explanation = summary +
            " No INF driver package was directly inside, but it "
            "contained another installer/archive. Next step:\n  " +
            result.next_command;
    } else {
        result.explanation = summary +
            " No INF driver package (.inf/.sys) was inside, so there "
            "is nothing for 'longenectl install' to install yet. "
            "Check the maker's download page for the driver package "
            "itself, not just a setup program.";
    }
    return result;
}

}  // namespace longene
