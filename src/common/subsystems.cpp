#include "longene/subsystems.hpp"

#include "longene/pe.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <map>
#include <set>
#include <sstream>

namespace fs = std::filesystem;

namespace longene {
namespace {

std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::vector<SubsystemInfo> builtin_catalog() {
    return {
        {
            "winrt",
            "WinRT Runtime & Activation",
            "in-process-pe",
            true,
            0x01u,
            {"combase.dll", "api-ms-win-core-winrt-l1-1-0.dll"},
            {"RoGetActivationFactory", "RoActivateInstance",
             "RoGetParameterizedTypeInstanceIID (RFC 4122 v5 SHA-1 IID synthesis)",
             "Windows.System.DispatcherQueue (GetForCurrentThread / DispatcherQueueTimer)",
             "Windows.UI.Composition (CompositorController / Compositor / DesktopWindowTarget / SpriteVisual)",
             "AsyncCausalityTracer", "WebAuthenticationCoreManager",
             "UISettings (IUISettings3)", "ApiInformation", "NetworkInformation",
             "PlatformDiagnosticsAndUsageDataSettings", "EducationSettings",
             "PlatformTelemetryClient", "Package / ApplicationData / Launcher"},
            "Paint.NET 5.2+, Power BI Desktop, Edge WebView2, SOLIDWORKS IM, Office/WinUI/MSIX apps"
        },
        {
            "shell",
            "Modern Shell, File Operations & DPI",
            "in-process-pe",
            true,
            0x02u,
            {"ole32.dll", "shell32.dll", "shcore.dll"},
            {"IFileOperation (CopyItem/CopyItems/MoveItem/MoveItems/DeleteItem/DeleteItems/RenameItem/NewItem)",
             "GetScaleFactorForMonitor", "GetDpiForMonitor",
             "SetProcessDpiAwareness", "Set/GetCurrentProcessExplicitAppUserModelID"},
            "Xara Designer Pro+, SOLIDWORKS eDrawings/IM, WinMerge, modern Shell file ops"
        },
        {
            "dwm",
            "DWM Windowing, Dark Mode, Touch & UIAnimation",
            "in-process-pe",
            true,
            0x04u,
            {"dwmapi.dll", "user32.dll", "uianimation.dll"},
            {"DwmSetWindowAttribute (Win10/11 Dark Mode, Corners, Mica)",
             "DwmGetWindowAttribute", "DwmIsCompositionEnabled",
             "DwmExtendFrameIntoClientArea", "RegisterTouchWindow",
             "SetGestureConfig", "SetProcess/ThreadDpiAwarenessContext",
             "UIAnimation COM (IUIAnimationManager / Timer / TransitionLibrary)"},
            "Paint.NET 5.2+, Windows 10/11 dark-mode apps, Chromium/WebView2 DPI awareness, touch editors"
        },
        {
            "gdi",
            "GDI / Direct2D 1.1-1.7 / DXGI 1.5 / D3DCompiler / WIC Translators",
            "in-process-pe",
            true,
            0x08u,
            {"gdi32.dll", "d2d1.dll", "dxgi.dll", "d3d11.dll", "d3dcompiler_47.dll", "windowscodecs.dll"},
            {"RoundRect (w<2||h<2 -> Rectangle)", "Polyline (<2 pts guard)",
             "Polygon / PolyPolyline / PolyPolygon",
             "Direct2D 1.1-1.7: ID2D1ColorContext1 (1008-byte IEC 61966-2.1 sRGB ICC), ID2D1EffectContext1/2, ID2D1GradientStopCollection1, ID2D1Geometry::Widen/Outline/Combine, ID2D1TransformGraph/ID2D1DrawInfo, ID2D1CommandList::Close, GetImageLocalBounds, CreateSharedBitmap(IWICBitmapLock), d2d_effect_create QI fix, built-in effect fallback",
             "DXGI 1.5: IDXGIDevice4, CreateSwapChainForComposition -> CreateSwapChainForHwnd, DXGIDeclareAdapterRemovalSupport",
             "D3DCompiler: D3DReflect -> ID3D11ShaderReflection::GetMinFeatureLevel",
             "IWICPixelFormatInfo::GetColorContext (sRGB Exif fallback)"},
            "Paint.NET 5.2+ (.NET 11 + Direct2D 1.7 + ComputeSharp), Xara Designer Pro+ dibdrv crash prevention"
        },
        {
            "appmodel",
            "AppModel & MSIX Package Identity",
            "in-process-pe",
            true,
            0x10u,
            {"kernelbase.dll", "kernel32.dll", "api-ms-win-appmodel-runtime-l1-1-0.dll"},
            {"GetCurrentPackageFullName", "GetCurrentPackageFamilyName",
             "GetCurrentPackageId", "GetPackagesByPackageFamily",
             "AppPolicyGetProcessTerminationMethod", "AppPolicyGetThreadInitializationType"},
            "Edge WebView2 113+, Affinity/MSIX unpacked apps, Windows App SDK checks"
        },
        {
            "wts",
            "Terminal Services & Session Info",
            "in-process-pe",
            true,
            0x20u,
            {"wtsapi32.dll", "kernel32.dll"},
            {"WTSGetActiveConsoleSessionId", "WTSOpenServerW/A",
             "WTSQuerySessionInformationW", "WTSFreeMemory"},
            "SOLIDWORKS eDrawings, licensing clients, Edge Update & multi-session probes"
        },
        {
            "webview2",
            "Edge WebView2 Live GDI Presentation Bridge",
            "in-process-pe",
            true,
            0x40u,
            {"WebView2Loader.dll", "msedgewebview2.exe", "dcomp.dll"},
            {"CreateCoreWebView2Environment(WithOptions) transparent COM wrapper",
             "Live CapturePreview -> gdiplus -> BitBlt presentation bridge (fixes blank Wine WebView2)",
             "AdditionalBrowserArguments (--no-sandbox/--disable-gpu/--disable-software-rasterizer/--disable-direct-composition)",
             "Per-app AppDefaults\\msedgewebview2.exe dcomp=\"\" override + Fixed-Version .cab unpacker"},
            "SOLIDWORKS IM, Affinity Studio 3.3+, Quicken Classic, Solid Edge, CAD/SaaS WebView2 UIs"
        },
        {
            "hardware",
            "USB / HID / SetupAPI / WinSCard / Serial Bridge",
            "ipc-bridge",
            true,
            0u,
            {"winusb.dll", "hid.dll", "setupapi.dll", "winscard.dll", "kernel32.dll"},
            {"CreateFile/DeviceIoControl -> longened IPC",
             "WinUSB, HID, SetupAPI, PC/SC Smart Card, COM/LPT"},
            "USB hardware dongles (Sentinel, WibuKey, Guardant, MARX, iLok) & PLC cables"
        }
    };
}

std::map<std::string, bool> load_overrides(const fs::path& cfg_path) {
    std::map<std::string, bool> out;
    std::ifstream in(cfg_path);
    if (!in) return out;
    std::string line;
    while (std::getline(in, line)) {
        auto pos = line.find('=');
        if (pos == std::string::npos) continue;
        std::string k = to_lower(line.substr(0, pos));
        std::string v = to_lower(line.substr(pos + 1));
        while (!k.empty() && std::isspace(static_cast<unsigned char>(k.back()))) k.pop_back();
        while (!v.empty() && std::isspace(static_cast<unsigned char>(v.back()))) v.pop_back();
        if (!k.empty()) out[k] = (v == "1" || v == "true" || v == "on" || v == "yes");
    }
    return out;
}

bool save_overrides(const fs::path& cfg_path, const std::map<std::string, bool>& ov) {
    std::error_code ec;
    fs::create_directories(cfg_path.parent_path(), ec);
    std::ofstream out(cfg_path, std::ios::trunc);
    if (!out) return false;
    out << "# PlugWine Windows Subsystem Translation Layer configuration\n";
    for (const auto& [k, v] : ov) {
        out << k << "=" << (v ? "1" : "0") << "\n";
    }
    return out.good();
}

}  // namespace

fs::path default_subsystems_config_path(const fs::path& config_dir_override) {
    if (!config_dir_override.empty()) return config_dir_override / "subsystems.conf";
    if (const char* xdg = std::getenv("XDG_CONFIG_HOME"); xdg && *xdg)
        return fs::path(xdg) / "longene-ng" / "subsystems.conf";
    const char* home = std::getenv("HOME");
    return fs::path(home && *home ? home : "/tmp") / ".config" / "longene-ng" / "subsystems.conf";
}

std::vector<SubsystemInfo> list_subsystems(const fs::path& config_dir_override) {
    auto items = builtin_catalog();
    auto ov = load_overrides(default_subsystems_config_path(config_dir_override));
    for (auto& item : items) {
        auto it = ov.find(item.id);
        if (it != ov.end()) item.enabled = it->second;
    }
    return items;
}

bool set_subsystem_enabled(const std::string& id, bool enabled,
                           const fs::path& config_dir_override) {
    std::string lid = to_lower(id);
    auto cfg_path = default_subsystems_config_path(config_dir_override);
    auto items = list_subsystems(config_dir_override);
    std::map<std::string, bool> ov;
    bool found = (lid == "all");
    for (const auto& it : items) {
        if (lid == "all" || it.id == lid) {
            ov[it.id] = enabled;
            if (it.id == lid) found = true;
        } else {
            ov[it.id] = it.enabled;
        }
    }
    if (!found) return false;
    return save_overrides(cfg_path, ov);
}

std::string build_plugwine_subsys_env(const fs::path& config_dir_override) {
    auto items = list_subsystems(config_dir_override);
    std::vector<std::string> active;
    size_t total_pe = 0;
    for (const auto& it : items) {
        if (it.pe_mask_bit == 0) continue;
        ++total_pe;
        if (it.enabled) active.push_back(it.id);
    }
    if (active.empty()) return "none";
    if (active.size() == total_pe) return "all";
    std::ostringstream os;
    for (size_t i = 0; i < active.size(); ++i) {
        if (i) os << ",";
        os << active[i];
    }
    return os.str();
}

namespace {

uint16_t rd_u16(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint16_t>(b[off] | (static_cast<uint16_t>(b[off + 1]) << 8));
}
uint32_t rd_u32(const std::vector<uint8_t>& b, size_t off) {
    return static_cast<uint32_t>(b[off]) |
           (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}

struct PeSecMap { uint32_t va, vsize, raw, rsize; };

bool rva_to_off(const std::vector<PeSecMap>& secs, uint32_t rva, size_t file_sz, size_t& out) {
    for (const auto& s : secs) {
        uint32_t span = std::max(s.vsize, s.rsize);
        if (rva >= s.va && rva < s.va + span) {
            size_t off = static_cast<size_t>(s.raw) + static_cast<size_t>(rva - s.va);
            if (off < file_sz) { out = off; return true; }
        }
    }
    return false;
}

std::vector<std::string> extract_pe_import_dlls(const std::vector<uint8_t>& b, bool& out_clr) {
    std::vector<std::string> dlls;
    out_clr = false;
    if (b.size() < 0x40 || b[0] != 'M' || b[1] != 'Z') return dlls;
    uint32_t lfanew = rd_u32(b, 0x3C);
    if (static_cast<size_t>(lfanew) + 24 > b.size()) return dlls;
    uint16_t nsec = rd_u16(b, lfanew + 6);
    uint16_t opt_sz = rd_u16(b, lfanew + 20);
    size_t opt_off = static_cast<size_t>(lfanew) + 24;
    if (opt_off + opt_sz > b.size() || opt_sz < 112) return dlls;
    uint16_t magic = rd_u16(b, opt_off);
    bool pe64 = (magic == 0x20B);
    size_t dd_off = opt_off + (pe64 ? 112 : 96);
    if (dd_off + 16 > opt_off + opt_sz) return dlls;
    uint32_t imp_rva = rd_u32(b, dd_off + 8);  // entry 1 = IMPORT
    if (dd_off + 15 * 8 <= opt_off + opt_sz) {
        if (rd_u32(b, dd_off + 14 * 8) != 0) out_clr = true;  // entry 14 = CLR
    }
    size_t sec_off = opt_off + opt_sz;
    std::vector<PeSecMap> secs;
    for (uint16_t i = 0; i < nsec && sec_off + 40 <= b.size(); ++i, sec_off += 40) {
        secs.push_back({rd_u32(b, sec_off + 12), rd_u32(b, sec_off + 8),
                        rd_u32(b, sec_off + 20), rd_u32(b, sec_off + 16)});
    }
    size_t imp_off = 0;
    if (!imp_rva || !rva_to_off(secs, imp_rva, b.size(), imp_off)) return dlls;
    for (size_t off = imp_off; off + 20 <= b.size(); off += 20) {
        uint32_t name_rva = rd_u32(b, off + 12);
        uint32_t ft = rd_u32(b, off + 16);
        if (name_rva == 0 && ft == 0) break;
        size_t noff = 0;
        if (!rva_to_off(secs, name_rva, b.size(), noff)) continue;
        std::string name;
        while (noff < b.size() && b[noff] != 0 && name.size() < 256)
            name.push_back(static_cast<char>(b[noff++]));
        if (!name.empty()) dlls.push_back(std::move(name));
    }
    return dlls;
}

}  // namespace

SubsystemAuditReport audit_subsystems_for_pe(const fs::path& pe_path,
                                             const fs::path& config_dir_override) {
    SubsystemAuditReport rep;
    rep.file_name = pe_path.filename().string();
    std::ifstream in(pe_path, std::ios::binary);
    if (!in) {
        rep.summary = "Could not open PE file: " + pe_path.string();
        return rep;
    }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)), {});
    auto parsed = parse_pe(bytes);
    if (!parsed.ok) {
        rep.summary = "Not a valid Windows PE binary: " + parsed.error;
        return rep;
    }
    rep.ok = true;
    rep.arch = parsed.info.is_pe32_plus ? "x64 (PE32+)" : "x86 (PE32)";
    if (parsed.info.subsystem == 1) {
        rep.needs_tier4_kvm = true;
        rep.kvm_reason = "Native kernel-mode PE subsystem (subsystem=1, Ring-0 .sys driver).";
    }

    bool has_clr = false;
    auto import_dlls = extract_pe_import_dlls(bytes, has_clr);
    if (has_clr) rep.is_dotnet = true;

    auto catalog = list_subsystems(config_dir_override);
    std::set<std::string> matched_subsys;
    std::set<std::string> matched_dlls;

    for (const auto& raw_dll : import_dlls) {
        std::string dll = to_lower(raw_dll);
        if (dll == "mscoree.dll") rep.is_dotnet = true;
        if (dll == "ntoskrnl.exe" || dll == "hal.dll" || dll == "ndis.sys" ||
            dll == "fltmgr.sys" || dll == "wdfldr.sys") {
            rep.needs_tier4_kvm = true;
            rep.kvm_reason = "Kernel-mode driver binary importing " + raw_dll +
                             " (user-space subsystem translation applies to Win32/WinRT apps, not Ring-0 drivers).";
        }
        for (const auto& sub : catalog) {
            for (const auto& td : sub.target_dlls) {
                std::string ltd = to_lower(td);
                bool hit = (dll == ltd) ||
                           (sub.id == "winrt" && dll.rfind("api-ms-win-core-winrt-", 0) == 0) ||
                           (sub.id == "appmodel" && dll.rfind("api-ms-win-appmodel-", 0) == 0);
                if (hit) {
                    matched_subsys.insert(sub.id);
                    matched_dlls.insert(raw_dll);
                }
            }
        }
    }
    rep.matched_subsystems.assign(matched_subsys.begin(), matched_subsys.end());
    rep.matched_dlls.assign(matched_dlls.begin(), matched_dlls.end());

    std::ostringstream os;
    os << rep.file_name << " (" << rep.arch << (rep.is_dotnet ? ", .NET CLR" : "") << "): ";
    if (rep.needs_tier4_kvm) {
        os << "Requires kernel/VM tier — " << rep.kvm_reason;
    } else if (rep.matched_subsystems.empty()) {
        os << "Standard Win32 imports — runs directly under Wine + PlugWine translators.";
    } else {
        os << rep.matched_subsystems.size() << " PlugWine subsystem translator(s) match (";
        for (size_t i = 0; i < rep.matched_subsystems.size(); ++i) {
            if (i) os << ", ";
            os << rep.matched_subsystems[i];
        }
        os << ") — no KVM VM needed for these user-space APIs.";
    }
    rep.summary = os.str();
    return rep;
}

namespace {

bool is_safe_rel_subdir(const std::string& raw) {
    if (raw.empty()) return false;
    if (raw[0] == '/' || raw[0] == '\\') return false;
    if (raw.size() >= 2 && std::isalpha(static_cast<unsigned char>(raw[0])) && raw[1] == ':')
        return false;
    size_t pos = 0;
    while (pos <= raw.size()) {
        size_t sep = raw.find_first_of("/\\", pos);
        std::string part = raw.substr(pos, sep == std::string::npos ? std::string::npos : sep - pos);
        if (part == "..") return false;
        if (sep == std::string::npos) break;
        pos = sep + 1;
    }
    return true;
}

bool dir_has_dll_or_manifest(const fs::path& dir) {
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        std::string ext = to_lower(entry.path().extension().string());
        if (ext == ".dll" || ext == ".manifest") return true;
    }
    return false;
}

std::string linux_to_wine_path(const fs::path& p) {
    std::error_code ec;
    fs::path abs = fs::weakly_canonical(p, ec);
    std::string s = ec ? p.string() : abs.string();
    if (s.empty()) return {};
    std::string out = (s[0] == '/') ? ("Z:" + s) : s;
    for (char& ch : out)
        if (ch == '/') ch = '\\';
    return out;
}

}  // namespace

std::vector<fs::path> resolve_exe_probing_paths(const fs::path& exe_path) {
    std::vector<fs::path> out;
    std::error_code ec;
    if (exe_path.empty()) return out;
    fs::path abs_exe = fs::weakly_canonical(exe_path, ec);
    if (ec) abs_exe = exe_path;
    fs::path exe_dir = abs_exe.parent_path();
    if (exe_dir.empty() || !fs::is_directory(exe_dir, ec)) return out;

    // Locate sibling <exe>.config (case-insensitive on Linux filesystems).
    std::string want_cfg = to_lower(abs_exe.filename().string() + ".config");
    fs::path cfg_path;
    for (const auto& entry : fs::directory_iterator(exe_dir, fs::directory_options::skip_permission_denied, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        if (to_lower(entry.path().filename().string()) == want_cfg) {
            cfg_path = entry.path();
            break;
        }
    }
    if (cfg_path.empty()) return out;

    std::ifstream in(cfg_path, std::ios::binary);
    if (!in) return out;
    std::ostringstream ss;
    ss << in.rdbuf();
    std::string xml = ss.str();
    std::string xml_low = to_lower(xml);

    std::set<std::string> seen;
    auto add_dir = [&](const fs::path& d) {
        std::error_code dec;
        if (!fs::is_directory(d, dec)) return;
        fs::path can = fs::weakly_canonical(d, dec);
        std::string key = dec ? d.string() : can.string();
        if (seen.insert(key).second) out.push_back(dec ? d : can);
    };

    size_t pos = 0;
    while ((pos = xml_low.find("privatepath", pos)) != std::string::npos) {
        size_t eq = xml.find('=', pos + 11);
        if (eq == std::string::npos) break;
        size_t q1 = xml.find_first_of("\"'", eq + 1);
        if (q1 == std::string::npos) break;
        char quote = xml[q1];
        size_t q2 = xml.find(quote, q1 + 1);
        if (q2 == std::string::npos) break;
        std::string list = xml.substr(q1 + 1, q2 - (q1 + 1));
        pos = q2 + 1;

        size_t s = 0;
        while (s <= list.size()) {
            size_t semi = list.find(';', s);
            std::string rel = list.substr(s, semi == std::string::npos ? std::string::npos : semi - s);
            while (!rel.empty() && std::isspace(static_cast<unsigned char>(rel.front()))) rel.erase(rel.begin());
            while (!rel.empty() && std::isspace(static_cast<unsigned char>(rel.back()))) rel.pop_back();
            if (is_safe_rel_subdir(rel)) {
                std::string norm = rel;
                for (char& ch : norm)
                    if (ch == '\\') ch = '/';
                fs::path sub = exe_dir / norm;
                if (fs::is_directory(sub, ec)) {
                    add_dir(sub);
                    // Also include immediate child SxS private assembly folders
                    // (e.g., Autodesk ODIS/odis.bs.win & ODIS/odis.bs.wx).
                    for (const auto& child : fs::directory_iterator(
                             sub, fs::directory_options::skip_permission_denied, ec)) {
                        if (child.is_directory(ec) && dir_has_dll_or_manifest(child.path()))
                            add_dir(child.path());
                    }
                }
            }
            if (semi == std::string::npos) break;
            s = semi + 1;
        }
    }
    return out;
}

std::string build_winepath_for_exe(const fs::path& exe_path,
                                   const std::vector<fs::path>& extra_dirs,
                                   const std::string& existing_winepath) {
    std::vector<std::string> parts;
    std::set<std::string> seen;
    auto push_win = [&](const std::string& wp) {
        if (wp.empty()) return;
        std::string key = to_lower(wp);
        if (seen.insert(key).second) parts.push_back(wp);
    };

    for (const auto& d : extra_dirs) {
        if (!d.empty()) push_win(linux_to_wine_path(d));
    }
    for (const auto& d : resolve_exe_probing_paths(exe_path)) {
        push_win(linux_to_wine_path(d));
    }
    if (!existing_winepath.empty()) {
        size_t s = 0;
        while (s <= existing_winepath.size()) {
            size_t semi = existing_winepath.find(';', s);
            std::string tok = existing_winepath.substr(
                s, semi == std::string::npos ? std::string::npos : semi - s);
            push_win(tok);
            if (semi == std::string::npos) break;
            s = semi + 1;
        }
    }

    std::ostringstream os;
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i) os << ';';
        os << parts[i];
    }
    return os.str();
}

}  // namespace longene
