#include "longene/msix.hpp"

#include "longene/app_library.hpp"
#include "longene/installer.hpp"
#include "longene/wine_installer.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <sys/wait.h>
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

std::string xml_unescape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        if (s[i] == '&') {
            if (s.compare(i, 6, "&quot;") == 0) { out.push_back('"'); i += 6; continue; }
            if (s.compare(i, 6, "&apos;") == 0) { out.push_back('\''); i += 6; continue; }
            if (s.compare(i, 5, "&amp;") == 0)  { out.push_back('&'); i += 5; continue; }
            if (s.compare(i, 4, "&lt;") == 0)   { out.push_back('<'); i += 4; continue; }
            if (s.compare(i, 4, "&gt;") == 0)   { out.push_back('>'); i += 4; continue; }
        }
        out.push_back(s[i++]);
    }
    return out;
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
    return xml_unescape(v);
}

std::string xml_extract_attr(const std::string& tag_chunk, const std::string& attr) {
    std::string needle = attr + "=\"";
    size_t p = tag_chunk.find(needle);
    if (p == std::string::npos) {
        needle = attr + "='";
        p = tag_chunk.find(needle);
        if (p == std::string::npos) return "";
        size_t q = tag_chunk.find('\'', p + needle.size());
        return q == std::string::npos
                   ? ""
                   : xml_unescape(tag_chunk.substr(p + needle.size(), q - (p + needle.size())));
    }
    size_t q = tag_chunk.find('"', p + needle.size());
    return q == std::string::npos
               ? ""
               : xml_unescape(tag_chunk.substr(p + needle.size(), q - (p + needle.size())));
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

std::string to_lower_str(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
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

int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

// Safely percent-decode a single filename/directory component inside VFS/
// (e.g., "DWG%20TrueView%202027" -> "DWG TrueView 2027"). Refuses decoded
// path separators, NULs, or "..".
std::string safe_url_decode_component(const std::string& name) {
    std::string out;
    out.reserve(name.size());
    for (size_t i = 0; i < name.size(); ++i) {
        if (name[i] == '%' && i + 2 < name.size()) {
            int hi = hex_val(name[i + 1]);
            int lo = hex_val(name[i + 2]);
            if (hi >= 0 && lo >= 0) {
                char decoded = static_cast<char>((hi << 4) | lo);
                if (decoded == '\0' || decoded == '/' || decoded == '\\')
                    return name;  // refuse unsafe decoded character
                out.push_back(decoded);
                i += 2;
                continue;
            }
        }
        out.push_back(name[i]);
    }
    if (out.empty() || out == "." || out == "..") return name;
    return out;
}

// Walk VFS/ bottom-up and percent-decode %XX names so AppxManifest.xml paths
// (which contain unencoded spaces) resolve directly on Linux filesystems.
void decode_vfs_percent_paths(const fs::path& vfs_root) {
    std::error_code ec;
    if (!fs::is_directory(vfs_root, ec)) return;
    std::vector<fs::path> entries;
    for (const auto& e : fs::recursive_directory_iterator(
             vfs_root, fs::directory_options::skip_permission_denied, ec)) {
        entries.push_back(e.path());
    }
    // Deepest paths first so renaming a directory doesn't invalidate child paths.
    std::sort(entries.begin(), entries.end(), [](const fs::path& a, const fs::path& b) {
        return a.string().size() > b.string().size();
    });
    for (const auto& p : entries) {
        std::string fname = p.filename().string();
        if (fname.find('%') == std::string::npos) continue;
        std::string dec = safe_url_decode_component(fname);
        if (dec != fname) {
            fs::path dst = p.parent_path() / dec;
            if (!fs::exists(dst, ec)) fs::rename(p, dst, ec);
        }
    }
}

ExtractOptions msix_extract_options() {
    ExtractOptions opts;
    opts.force = true;
    opts.max_entries = 65536;
    opts.max_total_bytes = 4ull * 1024 * 1024 * 1024;
    opts.max_entry_bytes = 1ull * 1024 * 1024 * 1024;
    return opts;
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency Windows regf binary hive reader for MSIX Registry.dat
// ---------------------------------------------------------------------------
uint16_t hive_u16(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint16_t>(b[off] | (static_cast<uint16_t>(b[off + 1]) << 8));
}
uint32_t hive_u32(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint32_t>(b[off]) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}
int32_t hive_i32(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<int32_t>(hive_u32(b, off));
}

std::string utf16le_to_utf8(const uint8_t* data, size_t byte_len) {
    std::string out;
    size_t n = byte_len / 2;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        uint16_t wc = static_cast<uint16_t>(data[i * 2] | (static_cast<uint16_t>(data[i * 2 + 1]) << 8));
        if (wc == 0) break;
        if (wc < 0x80) {
            out.push_back(static_cast<char>(wc));
        } else if (wc < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (wc >> 6)));
            out.push_back(static_cast<char>(0x80 | (wc & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xE0 | (wc >> 12)));
            out.push_back(static_cast<char>(0x80 | ((wc >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (wc & 0x3F)));
        }
    }
    return out;
}

std::string reg_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\r' || c == '\n') out += " ";
        else out.push_back(c);
    }
    return out;
}

std::string linux_to_win_zpath(const fs::path& p) {
    std::error_code ec;
    fs::path abs = fs::weakly_canonical(p, ec);
    std::string s = ec ? p.string() : abs.string();
    if (s.empty()) return {};
    std::string out = (s[0] == '/') ? ("Z:" + s) : s;
    for (char& c : out)
        if (c == '/') c = '\\';
    return out;
}

std::string expand_msix_vfs_tokens(std::string s, const fs::path& vfs_root) {
    if (vfs_root.empty() || s.find("[{") == std::string::npos) return s;
    const std::pair<const char*, const char*> kTokens[] = {
        {"[{ProgramFilesX64}]", "ProgramFilesX64"},
        {"[{ProgramFilesX86}]", "ProgramFilesX86"},
        {"[{ProgramFilesCommonX64}]", "ProgramFilesCommonX64"},
        {"[{ProgramFilesCommonX86}]", "ProgramFilesCommonX86"},
        {"[{AppData}]", "AppData"},
        {"[{LocalAppData}]", "LocalAppData"},
        {"[{Common AppData}]", "Common AppData"},
        {"[{SystemX64}]", "SystemX64"},
        {"[{SystemX86}]", "SystemX86"},
        {"[{Windows}]", "Windows"},
        {"[{Fonts}]", "Fonts"},
    };
    for (const auto& [tok, sub] : kTokens) {
        size_t tlen = std::strlen(tok);
        size_t pos = 0;
        std::string repl = linux_to_win_zpath(vfs_root / sub);
        while ((pos = s.find(tok, pos)) != std::string::npos) {
            s.replace(pos, tlen, repl);
            pos += repl.size();
        }
    }
    return s;
}

// Convert MSIX virtual registry path ("REGISTRY\MACHINE\..." / "REGISTRY\USER\...")
// into standard .reg root keys. Returns empty string for non-exportable root nodes.
std::string map_msix_reg_key(const std::string& raw_path) {
    std::string low = to_lower_str(raw_path);
    auto strip_prefix = [&](const std::string& pfx, const std::string& root) -> std::string {
        if (low == pfx) return root;
        if (low.size() > pfx.size() && low.compare(0, pfx.size(), pfx) == 0 &&
            raw_path[pfx.size()] == '\\') {
            return root + raw_path.substr(pfx.size());
        }
        return "";
    };
    if (auto m = strip_prefix("registry\\machine", "HKEY_LOCAL_MACHINE"); !m.empty()) return m;
    if (auto m = strip_prefix("registry\\user\\[{appuserprofilesid}]", "HKEY_CURRENT_USER"); !m.empty()) return m;
    if (auto m = strip_prefix("registry\\user", "HKEY_CURRENT_USER"); !m.empty()) return m;
    if (auto m = strip_prefix("machine", "HKEY_LOCAL_MACHINE"); !m.empty()) return m;
    if (auto m = strip_prefix("user", "HKEY_CURRENT_USER"); !m.empty()) return m;
    return "";
}

bool hive_cell_bounds(const std::vector<uint8_t>& b, uint32_t rel_off,
                      size_t& payload_off, size_t& payload_len) {
    constexpr size_t kHbinBase = 0x1000;
    if (rel_off == 0xffffffffu || rel_off > b.size()) return false;
    size_t cell = kHbinBase + static_cast<size_t>(rel_off);
    if (cell + 4 > b.size()) return false;
    int32_t sz = hive_i32(b, cell);
    if (sz >= 0) return false;  // unallocated cell
    uint32_t abs_sz = static_cast<uint32_t>(-sz);
    if (abs_sz < 8 || cell + abs_sz > b.size()) return false;
    payload_off = cell + 4;
    payload_len = abs_sz - 4;
    return true;
}

void walk_hive_nk(const std::vector<uint8_t>& b, uint32_t nk_off,
                  const std::string& parent_path, const fs::path& vfs_root,
                  std::ostringstream& reg_out, size_t& values_exported, int depth) {
    if (depth > 32) return;
    size_t off = 0, len = 0;
    if (!hive_cell_bounds(b, nk_off, off, len) || len < 76) return;
    if (b[off] != 'n' || b[off + 1] != 'k') return;

    uint16_t flags = hive_u16(b, off + 2);
    uint32_t subkey_cnt = hive_u32(b, off + 20);
    uint32_t subkey_list = hive_u32(b, off + 28);
    uint32_t val_cnt = hive_u32(b, off + 36);
    uint32_t val_list = hive_u32(b, off + 40);
    uint16_t name_len = hive_u16(b, off + 72);
    if (76u + name_len > len) return;

    std::string key_name;
    if (flags & 0x0020u) {
        key_name.assign(reinterpret_cast<const char*>(&b[off + 76]), name_len);
    } else {
        key_name = utf16le_to_utf8(&b[off + 76], name_len);
    }

    std::string cur_path;
    if (depth == 0) {
        // Root cell of MSIX Registry.dat is usually "REGISTRY" or "ROOT".
        cur_path = (to_lower_str(key_name) == "root") ? "" : key_name;
    } else {
        cur_path = parent_path.empty() ? key_name : (parent_path + "\\" + key_name);
    }

    // Export values for this key if it maps to HKLM / HKCU.
    std::string reg_key = map_msix_reg_key(cur_path);
    if (!reg_key.empty() && val_cnt > 0 && val_cnt <= 4096 && val_list != 0xffffffffu) {
        size_t voff = 0, vlen = 0;
        if (hive_cell_bounds(b, val_list, voff, vlen) &&
            static_cast<size_t>(val_cnt) * 4 <= vlen) {
            std::ostringstream key_block;
            size_t emitted = 0;
            for (uint32_t i = 0; i < val_cnt; ++i) {
                uint32_t vk_off = hive_u32(b, voff + i * 4);
                size_t ko = 0, kl = 0;
                if (!hive_cell_bounds(b, vk_off, ko, kl) || kl < 20) continue;
                if (b[ko] != 'v' || b[ko + 1] != 'k') continue;
                uint16_t vname_len = hive_u16(b, ko + 2);
                uint32_t data_len_raw = hive_u32(b, ko + 4);
                uint32_t data_off = hive_u32(b, ko + 8);
                uint32_t data_type = hive_u32(b, ko + 12);
                uint16_t vflags = hive_u16(b, ko + 16);
                if (20u + vname_len > kl) continue;

                std::string vname;
                if (vname_len > 0) {
                    if (vflags & 0x0001u)
                        vname.assign(reinterpret_cast<const char*>(&b[ko + 20]), vname_len);
                    else
                        vname = utf16le_to_utf8(&b[ko + 20], vname_len);
                }

                bool inline_data = (data_len_raw & 0x80000000u) != 0;
                uint32_t data_len = data_len_raw & 0x7fffffffu;
                const uint8_t* dp = nullptr;
                uint8_t inline_buf[4] = {};
                if (inline_data) {
                    if (data_len > 4) continue;
                    std::memcpy(inline_buf, &b[ko + 8], 4);
                    dp = inline_buf;
                } else if (data_len > 0 && data_len <= 1024 * 1024) {
                    size_t dof = 0, dln = 0;
                    if (!hive_cell_bounds(b, data_off, dof, dln) || data_len > dln) continue;
                    dp = &b[dof];
                }

                std::string lhs = vname.empty() ? "@" : ("\"" + reg_escape(vname) + "\"");
                if (data_type == 1 /* REG_SZ */ || data_type == 2 /* REG_EXPAND_SZ */) {
                    std::string sv = dp ? utf16le_to_utf8(dp, data_len) : "";
                    sv = expand_msix_vfs_tokens(sv, vfs_root);
                    key_block << lhs << "=\"" << reg_escape(sv) << "\"\r\n";
                    ++emitted;
                } else if (data_type == 4 /* REG_DWORD */ && dp && data_len >= 4) {
                    uint32_t dv = static_cast<uint32_t>(dp[0]) |
                                  (static_cast<uint32_t>(dp[1]) << 8) |
                                  (static_cast<uint32_t>(dp[2]) << 16) |
                                  (static_cast<uint32_t>(dp[3]) << 24);
                    char hex[16];
                    std::snprintf(hex, sizeof(hex), "%08x", dv);
                    key_block << lhs << "=dword:" << hex << "\r\n";
                    ++emitted;
                }
            }
            if (emitted > 0) {
                reg_out << "[" << reg_key << "]\r\n" << key_block.str() << "\r\n";
                values_exported += emitted;
            }
        }
    }

    // Recurse into subkeys (lf / lh / li / ri).
    if (subkey_cnt == 0 || subkey_cnt > 16384 || subkey_list == 0xffffffffu) return;
    size_t lo = 0, ll = 0;
    if (!hive_cell_bounds(b, subkey_list, lo, ll) || ll < 4) return;
    uint16_t cnt = hive_u16(b, lo + 2);
    if ((b[lo] == 'l' && (b[lo + 1] == 'f' || b[lo + 1] == 'h'))) {
        for (uint16_t i = 0; i < cnt && 4u + (i + 1u) * 8u <= ll; ++i) {
            walk_hive_nk(b, hive_u32(b, lo + 4 + i * 8), cur_path, vfs_root,
                         reg_out, values_exported, depth + 1);
        }
    } else if (b[lo] == 'l' && b[lo + 1] == 'i') {
        for (uint16_t i = 0; i < cnt && 4u + (i + 1u) * 4u <= ll; ++i) {
            walk_hive_nk(b, hive_u32(b, lo + 4 + i * 4), cur_path, vfs_root,
                         reg_out, values_exported, depth + 1);
        }
    } else if (b[lo] == 'r' && b[lo + 1] == 'i') {
        for (uint16_t i = 0; i < cnt && 4u + (i + 1u) * 4u <= ll; ++i) {
            uint32_t sub_list = hive_u32(b, lo + 4 + i * 4);
            size_t slo = 0, sll = 0;
            if (!hive_cell_bounds(b, sub_list, slo, sll) || sll < 4) continue;
            uint16_t scnt = hive_u16(b, slo + 2);
            if (b[slo] == 'l' && (b[slo + 1] == 'f' || b[slo + 1] == 'h')) {
                for (uint16_t j = 0; j < scnt && 4u + (j + 1u) * 8u <= sll; ++j)
                    walk_hive_nk(b, hive_u32(b, slo + 4 + j * 8), cur_path, vfs_root,
                                 reg_out, values_exported, depth + 1);
            } else if (b[slo] == 'l' && b[slo + 1] == 'i') {
                for (uint16_t j = 0; j < scnt && 4u + (j + 1u) * 4u <= sll; ++j)
                    walk_hive_nk(b, hive_u32(b, slo + 4 + j * 4), cur_path, vfs_root,
                                 reg_out, values_exported, depth + 1);
            }
        }
    }
}

void apply_reg_to_prefix(const fs::path& reg_file, const std::string& wine_prefix) {
    if (wine_prefix.empty()) return;
    std::string wine = find_wine_binary();
    if (wine.empty()) return;
    pid_t pid = ::fork();
    if (pid == 0) {
        ::setenv("WINEPREFIX", wine_prefix.c_str(), 1);
        ::setenv("WINEDEBUG", "-all", 1);
        ::setenv("WINEDLLOVERRIDES", "mscoree,mshtml=", 1);
        std::string reg_s = reg_file.string();
        char* argv[] = {const_cast<char*>(wine.c_str()),
                        const_cast<char*>("regedit"),
                        const_cast<char*>("/S"),
                        const_cast<char*>(reg_s.c_str()),
                        nullptr};
        ::execvp(argv[0], argv);
        _exit(127);
    }
    if (pid > 0) {
        int status = 0;
        ::waitpid(pid, &status, 0);
    }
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
        entry.parameters = xml_extract_attr(chunk, "uap10:Parameters");
        if (entry.parameters.empty()) entry.parameters = xml_extract_attr(chunk, "Parameters");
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

bool export_msix_registry_dat(const fs::path& hive_path,
                              const fs::path& vfs_root,
                              const fs::path& out_reg_file,
                              size_t& out_values_exported,
                              std::string* out_error) {
    out_values_exported = 0;
    std::ifstream in(hive_path, std::ios::binary);
    if (!in) {
        if (out_error) *out_error = "Could not open Registry.dat hive: " + hive_path.string();
        return false;
    }
    std::vector<uint8_t> b((std::istreambuf_iterator<char>(in)), {});
    if (b.size() < 0x1020 || std::memcmp(b.data(), "regf", 4) != 0) {
        if (out_error) *out_error = "Not a valid Windows regf registry hive.";
        return false;
    }
    uint32_t root_off = hive_u32(b, 0x24);
    std::ostringstream reg_out;
    reg_out << "Windows Registry Editor Version 5.00\r\n\r\n"
            << "; Exported from MSIX Registry.dat by PlugWine\r\n\r\n";
    walk_hive_nk(b, root_off, "", vfs_root, reg_out, out_values_exported, 0);

    std::error_code ec;
    fs::create_directories(out_reg_file.parent_path(), ec);
    std::ofstream out(out_reg_file, std::ios::binary | std::ios::trunc);
    if (!out) {
        if (out_error) *out_error = "Could not write " + out_reg_file.string();
        return false;
    }
    out << reg_out.str();
    return out.good();
}

MsixManifestInfo inspect_msix_bytes(const std::vector<uint8_t>& bytes,
                                    const std::string& filename) {
    fs::path tmp = fs::temp_directory_path() /
                   ("plugwine-msix-inspect-" + std::to_string(::getpid()));
    std::error_code ec;
    fs::remove_all(tmp, ec);
    auto opts = msix_extract_options();
    auto ex = extract_installer(bytes, filename.empty() ? "package.msix" : filename,
                                tmp.string(), opts);
    MsixManifestInfo info;
    if (!ex.ok) {
        fs::remove_all(tmp, ec);
        info.error = "Could not inspect MSIX/AppX archive: " + ex.explanation;
        return info;
    }
    fs::path manifest_path = tmp / "AppxManifest.xml";
    bool has_vfs = fs::is_directory(tmp / "VFS", ec);
    bool has_reg = fs::is_regular_file(tmp / "Registry.dat", ec);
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
    info.has_vfs = has_vfs;
    info.has_registry_dat = has_reg;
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

    auto opts = msix_extract_options();
    auto ex = extract_installer(bytes, filename.empty() ? "package.msix" : filename,
                                target.string(), opts);
    if (!ex.ok) {
        res.message = "Could not unpack MSIX/AppX archive: " + ex.explanation;
        return res;
    }

    res.out_dir = target;
    std::error_code ec;

    // Decode percent-encoded %20 etc. inside VFS/ (e.g., Autodesk ADIX / MSIX VFS).
    fs::path vfs_dir = target / "VFS";
    if (fs::is_directory(vfs_dir, ec)) {
        decode_vfs_percent_paths(vfs_dir);
    }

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
    res.manifest.has_vfs = fs::is_directory(vfs_dir, ec);
    res.manifest.has_registry_dat = fs::is_regular_file(target / "Registry.dat", ec);

    // Export MSIX Registry.dat (binary regf hive) into plugwine-msix-registry.reg
    // and import into wine_prefix when provided.
    if (res.manifest.has_registry_dat) {
        fs::path reg_out = target / "plugwine-msix-registry.reg";
        size_t nvals = 0;
        if (export_msix_registry_dat(target / "Registry.dat", vfs_dir, reg_out, nvals)) {
            res.registry_reg_file = reg_out;
            res.registry_values_exported = nvals;
            if (!wine_prefix.empty() && nvals > 0) apply_reg_to_prefix(reg_out, wine_prefix);
        }
    }

    // Resolve declared <Application Executable="..."> paths first.
    for (const auto& app : res.manifest.applications) {
        fs::path cand = target / app.executable;
        if (fs::is_regular_file(cand, ec)) {
            res.exe_paths.push_back(cand);
        }
    }
    // Fallback: scan extracted files (and decoded VFS/) for .exe binaries.
    if (res.exe_paths.empty()) {
        for (const auto& e : fs::recursive_directory_iterator(
                 target, fs::directory_options::skip_permission_denied, ec)) {
            if (e.is_regular_file(ec) && ends_with_ci(e.path().filename().string(), ".exe"))
                res.exe_paths.push_back(e.path());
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
    if (res.registry_values_exported > 0) {
        msg << ", exported " << res.registry_values_exported << " Registry.dat values";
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
