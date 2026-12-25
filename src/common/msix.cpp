#include "longene/msix.hpp"

#include "longene/app_library.hpp"
#include "longene/installer.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <unistd.h>

namespace fs = std::filesystem;

namespace longene {
namespace {

std::string sanitize_slug(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.')
            out.push_back(static_cast<char>(c));
        else if (!out.empty() && out.back() != '-')
            out.push_back('-');
    }
    while (!out.empty() && (out.back() == '-' || out.back() == '.')) out.pop_back();
    return out.empty() ? "msix-app" : out;
}

std::string xml_extract_tag_text(const std::string& xml, const std::string& tag) {
    std::string open = "<" + tag;
    size_t p = xml.find(open);
    if (p == std::string::npos) return "";
    size_t gt = xml.find('>', p + open.size());
    if (gt == std::string::npos) return "";
    std::string close = "</" + tag + ">";
    size_t end = xml.find(close, gt + 1);
    if (end == std::string::npos) return "";
    std::string v = xml.substr(gt + 1, end - (gt + 1));
    while (!v.empty() && std::isspace(static_cast<unsigned char>(v.front()))) v.erase(v.begin());
    while (!v.empty() && std::isspace(static_cast<unsigned char>(v.back()))) v.pop_back();
    return v;
}

std::string xml_extract_attr(const std::string& tag_chunk, const std::string& attr) {
    std::string needle = attr + "=\"";
    size_t p = tag_chunk.find(needle);
    if (p == std::string::npos) {
        needle = attr + "='";
        p = tag_chunk.find(needle);
        if (p == std::string::npos) return "";
        size_t q = tag_chunk.find('\'', p + needle.size());
        return q == std::string::npos ? "" : tag_chunk.substr(p + needle.size(), q - (p + needle.size()));
    }
    size_t q = tag_chunk.find('"', p + needle.size());
    return q == std::string::npos ? "" : tag_chunk.substr(p + needle.size(), q - (p + needle.size()));
}

bool ends_with_ci(const std::string& s, const char* suf) {
    size_t n = std::strlen(suf);
    if (s.size() < n) return false;
    for (size_t i = 0; i < n; ++i) {
        if (std::tolower(static_cast<unsigned char>(s[s.size() - n + i])) !=
            std::tolower(static_cast<unsigned char>(suf[i])))
            return false;
    }
    return true;
}

std::string normalize_rel_path(std::string p) {
    for (char& c : p)
        if (c == '\\') c = '/';
    while (!p.empty() && p.front() == '/') p.erase(p.begin());
    return p;
}

std::string read_text_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return "";
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

}  // namespace

fs::path default_msix_root() {
    if (const char* xdg = std::getenv("XDG_DATA_HOME"); xdg && *xdg)
        return fs::path(xdg) / "longene-ng" / "msix";
    const char* home = std::getenv("HOME");
    return fs::path(home && *home ? home : "/tmp") / ".local" / "share" /
           "longene-ng" / "msix";
}

MsixManifestInfo parse_appx_manifest(const std::string& xml) {
    MsixManifestInfo info;
    if (xml.find("<Package") == std::string::npos) {
        info.error = "Not a valid AppxManifest.xml (missing <Package> root).";
        return info;
    }
    if (size_t id_pos = xml.find("<Identity"); id_pos != std::string::npos) {
        size_t gt = xml.find('>', id_pos);
        if (gt != std::string::npos) {
            std::string chunk = xml.substr(id_pos, gt - id_pos + 1);
            info.identity_name = xml_extract_attr(chunk, "Name");
            info.publisher = xml_extract_attr(chunk, "Publisher");
            info.version = xml_extract_attr(chunk, "Version");
            info.architecture = xml_extract_attr(chunk, "ProcessorArchitecture");
        }
    }
    info.display_name = xml_extract_tag_text(xml, "DisplayName");
    info.publisher_display_name = xml_extract_tag_text(xml, "PublisherDisplayName");
    if (info.display_name.empty() || info.display_name.rfind("ms-resource:", 0) == 0) {
        info.display_name = info.identity_name;
    }

    size_t pos = 0;
    while ((pos = xml.find("<Application ", pos)) != std::string::npos) {
        size_t gt = xml.find('>', pos);
        if (gt == std::string::npos) break;
        std::string chunk = xml.substr(pos, gt - pos + 1);
        MsixAppEntry entry;
        entry.id = xml_extract_attr(chunk, "Id");
        entry.executable = normalize_rel_path(xml_extract_attr(chunk, "Executable"));
        // Look ahead for uap:VisualElements DisplayName inside this Application block.
        size_t app_end = xml.find("</Application>", gt);
        if (app_end != std::string::npos) {
            std::string block = xml.substr(gt, app_end - gt);
            size_t ve = block.find("VisualElements");
            if (ve != std::string::npos) {
                size_t vegt = block.find('>', ve);
                if (vegt != std::string::npos) {
                    std::string dn = xml_extract_attr(block.substr(ve, vegt - ve + 1), "DisplayName");
                    if (!dn.empty() && dn.rfind("ms-resource:", 0) != 0)
                        entry.display_name = dn;
                }
            }
        }
        if (entry.display_name.empty()) entry.display_name = info.display_name;
        if (!entry.executable.empty()) info.applications.push_back(std::move(entry));
        pos = gt + 1;
    }

    info.ok = !info.identity_name.empty() || !info.applications.empty();
    if (!info.ok) info.error = "AppxManifest.xml contained no <Identity> or <Application> entries.";
    return info;
}

MsixManifestInfo inspect_msix_bytes(const std::vector<uint8_t>& bytes,
                                    const std::string& filename) {
    fs::path tmp = fs::temp_directory_path() /
                   ("plugwine-msix-inspect-" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(tmp, ec);
    ExtractOptions opts;
    opts.force = true;
    auto ex = extract_installer(bytes, filename.empty() ? "package.msix" : filename,
                                tmp.string(), opts);
    MsixManifestInfo info;
    if (!ex.ok) {
        fs::remove_all(tmp, ec);
        info.error = "Could not inspect MSIX/AppX archive: " + ex.explanation;
        return info;
    }
    fs::path manifest_path = tmp / "AppxManifest.xml";
    if (!fs::exists(manifest_path, ec)) {
        for (const auto& rel : ex.extracted_files) {
            if (ends_with_ci(rel, "AppxManifest.xml")) {
                manifest_path = tmp / rel;
                break;
            }
        }
    }
    if (!fs::exists(manifest_path, ec)) {
        fs::remove_all(tmp, ec);
        info.error = "Archive unpacked, but no AppxManifest.xml was found inside.";
        return info;
    }
    info = parse_appx_manifest(read_text_file(manifest_path));
    fs::remove_all(tmp, ec);
    return info;
}

MsixUnpackResult unpack_msix_bytes(const std::vector<uint8_t>& bytes,
                                   const std::string& filename,
                                   const fs::path& out_dir,
                                   bool save_to_library,
                                   const std::string& wine_prefix) {
    MsixUnpackResult res;
    std::string stem = fs::path(filename.empty() ? "package.msix" : filename).stem().string();
    fs::path target = out_dir.empty()
                          ? (default_msix_root() / sanitize_slug(stem))
                          : out_dir;

    ExtractOptions opts;
    opts.force = true;
    auto ex = extract_installer(bytes, filename.empty() ? "package.msix" : filename,
                                target.string(), opts);
    if (!ex.ok) {
        res.message = "Could not unpack MSIX/AppX archive: " + ex.explanation;
        return res;
    }

    res.out_dir = target;
    std::error_code ec;
    fs::path manifest_path = target / "AppxManifest.xml";
    if (!fs::exists(manifest_path, ec)) {
        for (const auto& rel : ex.extracted_files) {
            if (ends_with_ci(rel, "AppxManifest.xml")) {
                manifest_path = target / rel;
                break;
            }
        }
    }
    if (fs::exists(manifest_path, ec)) {
        res.manifest = parse_appx_manifest(read_text_file(manifest_path));
    } else {
        res.manifest.display_name = stem;
        res.manifest.error = "No AppxManifest.xml found (scanned extracted .exe files instead).";
    }

    // Resolve declared <Application Executable="..."> paths first.
    for (const auto& app : res.manifest.applications) {
        fs::path cand = target / app.executable;
        if (fs::is_regular_file(cand, ec)) {
            res.exe_paths.push_back(cand);
        }
    }
    // Fallback: scan extracted files for .exe binaries.
    if (res.exe_paths.empty()) {
        for (const auto& rel : ex.extracted_files) {
            if (ends_with_ci(rel, ".exe")) {
                fs::path cand = target / rel;
                if (fs::is_regular_file(cand, ec)) res.exe_paths.push_back(cand);
            }
        }
    }

    if (save_to_library && !res.exe_paths.empty()) {
        AppLibrary lib;
        SavedApp sa;
        sa.name = res.manifest.display_name.empty() ? stem : res.manifest.display_name;
        sa.exe_path = res.exe_paths.front().string();
        sa.wine_prefix = wine_prefix;
        sa.bridge_dlls = true;
        auto saved = lib.save(std::move(sa));
        res.saved_app_id = saved.id;
    }

    res.ok = true;
    std::ostringstream msg;
    msg << "Safely unpacked " << (res.manifest.display_name.empty() ? stem : res.manifest.display_name);
    if (!res.manifest.version.empty()) msg << " v" << res.manifest.version;
    msg << " into " << target.string() << " (" << ex.extracted_files.size() << " files";
    if (!res.exe_paths.empty()) {
        msg << ", primary app: " << res.exe_paths.front().filename().string();
    }
    msg << ").";
    if (!res.saved_app_id.empty()) msg << " Saved to My Apps for 1-click launch!";
    res.message = msg.str();
    return res;
}

MsixUnpackResult unpack_msix_file(const fs::path& msix_path,
                                  const fs::path& out_dir,
                                  bool save_to_library,
                                  const std::string& wine_prefix) {
    MsixUnpackResult res;
    std::ifstream in(msix_path, std::ios::binary);
    if (!in) {
        res.message = "Could not open MSIX/AppX file: " + msix_path.string();
        return res;
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), {});
    return unpack_msix_bytes(bytes, msix_path.filename().string(), out_dir,
                             save_to_library, wine_prefix);
}

}  // namespace longene
