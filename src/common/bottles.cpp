#include "longene/bottles.hpp"

#include "longene/webview2.hpp"
#include "longene/wine_installer.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <map>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace longene {
namespace {

std::string slugify(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c)) out.push_back(static_cast<char>(std::tolower(c)));
        else if ((c == '-' || c == '_' || c == ' ') && !out.empty() && out.back() != '-')
            out.push_back('-');
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    return out.empty() ? "bottle" : out;
}

bool cmd_on_path(const char* prog) {
    const char* raw = std::getenv("PATH");
    if (!raw) return false;
    std::string p(raw);
    size_t pos = 0;
    while (pos <= p.size()) {
        size_t c = p.find(':', pos);
        std::string dir = p.substr(pos, c == std::string::npos ? std::string::npos : c - pos);
        if (!dir.empty() && ::access((fs::path(dir) / prog).c_str(), X_OK) == 0)
            return true;
        if (c == std::string::npos) break;
        pos = c + 1;
    }
    return false;
}

std::string join_csv(const std::vector<std::string>& v) {
    std::ostringstream o;
    for (size_t i = 0; i < v.size(); ++i) {
        if (i) o << ",";
        o << v[i];
    }
    return o.str();
}

std::vector<std::string> split_csv(const std::string& s) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < s.size()) {
        size_t c = s.find(',', pos);
        std::string item = s.substr(pos, c == std::string::npos ? std::string::npos : c - pos);
        if (!item.empty()) out.push_back(item);
        if (c == std::string::npos) break;
        pos = c + 1;
    }
    return out;
}

int run_argv_env(const std::vector<std::string>& argv_s,
                 const std::map<std::string, std::string>& env_add) {
    pid_t pid = ::fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        for (const auto& [k, v] : env_add) ::setenv(k.c_str(), v.c_str(), 1);
        std::vector<char*> argv;
        argv.reserve(argv_s.size() + 1);
        for (const auto& a : argv_s) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

std::string winver_reg_string(const std::string& wv) {
    if (wv == "win11") return "win11";
    if (wv == "win7") return "win7";
    return "win10";
}

}  // namespace

fs::path default_bottles_root() {
    if (const char* xdg = std::getenv("XDG_DATA_HOME"); xdg && *xdg)
        return fs::path(xdg) / "longene-ng" / "bottles";
    const char* home = std::getenv("HOME");
    return fs::path(home && *home ? home : "/tmp") / ".local" / "share" /
           "longene-ng" / "bottles";
}

std::vector<AppRecipe> builtin_app_recipes() {
    return {
        {"industrial-plc",
         "Industrial / USB Dongle / PLC & SCADA",
         "Industrial",
         "win64",
         "win10",
         {"vcrun2022", "corefonts"},
         true,
         "Pre-wired for WinUSB, HID, SetupAPI, WinSCard CCID, serial COM, and Sentinel/CodeMeter/Guardant/WibuKey/MARX licence bridges."},
        {"finance-quicken",
         "Quicken Classic & QuickBooks Desktop",
         "Finance",
         "win64",
         "win10",
         {"vcrun2022", "dotnet48", "corefonts", "webview2-fixed"},
         false,
         "Applies the Chromium WebView2 --no-sandbox/--disable-gpu fix so Quicken/QuickBooks sign-in dialogs never show a black rectangle."},
        {"cad-solidworks",
         "CAD & Engineering (SOLIDWORKS / Solid Edge / AutoCAD)",
         "CAD",
         "win64",
         "win10",
         {"vcrun2022", "dotnet48", "corefonts", "dxvk", "webview2-fixed"},
         true,
         "64-bit CAD bottle with DXVK GPU translation, WebView2 start-page fix, and dongle/network licence service bridging."},
        {"creative-affinity",
         "Creative & MSIX Desktop Apps (Affinity V2 / Xara Designer Pro+)",
         "Creative",
         "win64",
         "win10",
         {"vcrun2022", "dotnet48", "dxvk", "corefonts", "webview2-fixed"},
         false,
         "Pairs with PlugWine's Safe MSIX Unpacker, WebView2 fix, and IFileOperation + GDI RoundRect Wine shims for Affinity V2, Xara Designer Pro+, and modern creative apps."},
        {"audio-daw",
         "Pro Audio DAW & Plugins (ASIO / iLok / eLicenser)",
         "Audio",
         "win64",
         "win10",
         {"vcrun2022", "corefonts", "wineasio"},
         true,
         "Configures PipeWire/JACK WineASIO low-latency audio routing plus iLok/CodeMeter/eLicenser hardware & service bridging."},
        {"legacy-32bit",
         "Legacy 32-Bit Windows Business App (Win7 WoW)",
         "Legacy",
         "win32",
         "win7",
         {"vcrun2015", "corefonts"},
         true,
         "Classic 32-bit Windows 7 bottle for older accounting, serial, LPT parport, and 32-bit dongle-protected tools."},
    };
}

std::optional<AppRecipe> find_app_recipe(const std::string& recipe_id) {
    for (const auto& r : builtin_app_recipes())
        if (r.id == recipe_id) return r;
    return std::nullopt;
}

BottleManager::BottleManager(fs::path root) : root_(std::move(root)) {}

std::vector<Bottle> BottleManager::list() const {
    std::vector<Bottle> out;
    std::ifstream in(db_file());
    if (!in) return out;
    Bottle cur;
    bool in_sec = false;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty() || line[0] == '#') continue;
        if (line.front() == '[' && line.back() == ']') {
            if (in_sec && !cur.id.empty()) out.push_back(cur);
            cur = Bottle{};
            cur.id = line.substr(1, line.size() - 2);
            in_sec = true;
            continue;
        }
        if (!in_sec) continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        if (k == "name") cur.name = v;
        else if (k == "prefix_path") cur.prefix_path = v;
        else if (k == "arch") cur.arch = v;
        else if (k == "windows_version") cur.windows_version = v;
        else if (k == "recipe_id") cur.recipe_id = v;
        else if (k == "components") cur.installed_components = split_csv(v);
        else if (k == "webview2_fix") cur.webview2_fix = (v == "1" || v == "true");
        else if (k == "bridge_dlls") cur.bridge_dlls = (v != "0" && v != "false");
    }
    if (in_sec && !cur.id.empty()) out.push_back(cur);
    return out;
}

std::optional<Bottle> BottleManager::find(const std::string& id_or_name) const {
    auto all = list();
    for (const auto& b : all)
        if (b.id == id_or_name || b.name == id_or_name) return b;
    return std::nullopt;
}

bool BottleManager::save_all(const std::vector<Bottle>& bottles) const {
    std::error_code ec;
    fs::create_directories(root_, ec);
    std::ofstream out(db_file());
    if (!out) return false;
    out << "# PlugWine App Bottles Database\n";
    for (const auto& b : bottles) {
        out << "[" << b.id << "]\n"
            << "name=" << b.name << "\n"
            << "prefix_path=" << b.prefix_path.string() << "\n"
            << "arch=" << b.arch << "\n"
            << "windows_version=" << b.windows_version << "\n"
            << "recipe_id=" << b.recipe_id << "\n"
            << "components=" << join_csv(b.installed_components) << "\n"
            << "webview2_fix=" << (b.webview2_fix ? "1" : "0") << "\n"
            << "bridge_dlls=" << (b.bridge_dlls ? "1" : "0") << "\n\n";
    }
    return static_cast<bool>(out);
}

Bottle BottleManager::create(const std::string& name,
                             const std::string& recipe_id,
                             const std::string& arch_override,
                             const std::string& winver_override,
                             bool dry_run) {
    Bottle b;
    b.name = name.empty() ? "My Bottle" : name;
    b.id = slugify(b.name);
    auto existing = list();
    // Ensure unique ID if another bottle has the same slug.
    int suffix = 2;
    std::string base_id = b.id;
    while (std::any_of(existing.begin(), existing.end(),
                       [&](const Bottle& x) { return x.id == b.id; })) {
        b.id = base_id + "-" + std::to_string(suffix++);
    }

    b.prefix_path = root_ / b.id;
    if (auto rec = find_app_recipe(recipe_id)) {
        b.recipe_id = rec->id;
        b.arch = rec->arch;
        b.windows_version = rec->windows_version;
        b.bridge_dlls = rec->bridge_dlls;
    }
    if (!arch_override.empty()) b.arch = arch_override;
    if (!winver_override.empty()) b.windows_version = winver_override;

    if (!dry_run) {
        std::error_code ec;
        fs::create_directories(b.prefix_path / "drive_c", ec);
        // Write bottle Windows-version metadata .reg so it's ready immediately.
        std::ofstream wreg(b.prefix_path / "plugwine-winver.reg", std::ios::binary);
        if (wreg) {
            wreg << "Windows Registry Editor Version 5.00\r\n\r\n"
                 << "[HKEY_CURRENT_USER\\Software\\Wine]\r\n"
                 << "\"Version\"=\"" << winver_reg_string(b.windows_version) << "\"\r\n";
        }
        // Automatically apply WebView2 Wine fix if the recipe requests it.
        if (auto rec = find_app_recipe(b.recipe_id)) {
            if (std::find(rec->components.begin(), rec->components.end(), "webview2-fixed") !=
                rec->components.end()) {
                auto wv = configure_webview2_for_prefix(b.prefix_path, {}, false);
                if (wv.ok) {
                    b.webview2_fix = true;
                    b.installed_components.push_back("webview2-fixed");
                }
            }
        }
        existing.push_back(b);
        save_all(existing);
    }
    return b;
}

bool BottleManager::remove(const std::string& id, bool delete_files) {
    auto existing = list();
    fs::path to_del;
    auto it = std::remove_if(existing.begin(), existing.end(), [&](const Bottle& b) {
        if (b.id == id) {
            to_del = b.prefix_path;
            return true;
        }
        return false;
    });
    if (it == existing.end()) return false;
    existing.erase(it, existing.end());
    save_all(existing);
    if (delete_files && !to_del.empty()) {
        std::error_code ec;
        fs::remove_all(to_del, ec);
    }
    return true;
}

BottleActionResult BottleManager::install_component(
    const std::string& bottle_id, const std::string& component, bool dry_run,
    const std::function<void(const std::string&)>& on_log) {
    BottleActionResult res;
    res.dry_run = dry_run;
    auto all = list();
    auto it = std::find_if(all.begin(), all.end(), [&](const Bottle& b) {
        return b.id == bottle_id || b.name == bottle_id;
    });
    if (it == all.end()) {
        res.message = "Bottle not found: " + bottle_id;
        return res;
    }

    auto emit = [&](const std::string& line) {
        res.steps.push_back(line);
        if (on_log) on_log(line);
    };

    if (component == "webview2-fixed" || component == "webview2") {
        auto wv = configure_webview2_for_prefix(it->prefix_path, {}, dry_run, emit);
        res.ok = wv.ok;
        res.message = wv.message;
        if (wv.ok && !dry_run) {
            it->webview2_fix = true;
            if (std::find(it->installed_components.begin(), it->installed_components.end(),
                          "webview2-fixed") == it->installed_components.end())
                it->installed_components.push_back("webview2-fixed");
            save_all(all);
        }
        return res;
    }

    if (component == "wineasio") {
        auto aud = inspect_audio_bridge_status();
        emit(aud.summary);
        if (dry_run) {
            res.ok = true;
            res.message = "[dry-run] Would register wineasio64.dll / wineasio32.dll via regsvr32 in " +
                          it->prefix_path.string() + " (" + aud.summary + ")";
            return res;
        }
        if (!aud.wineasio_present) {
            res.ok = false;
            res.message = aud.summary + ". " + aud.fix_hint;
            return res;
        }
        std::string wine = find_wine_binary();
        if (wine.empty()) {
            res.message = "Wine is not installed yet. Click 'Install Wine Now' first.";
            return res;
        }
        std::map<std::string, std::string> env = {
            {"WINEPREFIX", it->prefix_path.string()},
            {"WINEARCH", it->arch},
            {"WINEDEBUG", "-all"},
        };
        int rc = run_argv_env({wine, "regsvr32", "wineasio64.dll"}, env);
        res.ok = (rc == 0);
        res.message = res.ok
                          ? "Registered WineASIO (PipeWire/JACK low-latency bridge) in bottle '" + it->name + "'."
                          : "regsvr32 wineasio64.dll failed (exit " + std::to_string(rc) + "). " + aud.fix_hint;
        if (res.ok) {
            if (std::find(it->installed_components.begin(), it->installed_components.end(),
                          "wineasio") == it->installed_components.end())
                it->installed_components.push_back("wineasio");
            save_all(all);
        }
        return res;
    }

    // Standard winetricks verbs: vcrun2022, vcrun2015, dotnet48, dotnet8, corefonts, dxvk
    std::string verb = component;
    if (verb == "dotnet8") verb = "dotnetdesktop8";
    if (dry_run) {
        res.ok = true;
        res.message = "[dry-run] Would run: WINEPREFIX=" + it->prefix_path.string() +
                      " WINEARCH=" + it->arch + " winetricks -q " + verb;
        emit(res.message);
        return res;
    }

    if (!cmd_on_path("winetricks")) {
        res.ok = false;
        res.message = "winetricks is not installed. Install it with: sudo apt install winetricks "
                      "(or run 'plugwine install-wine') then retry '" + component + "'.";
        return res;
    }

    std::string wine = find_wine_binary();
    std::map<std::string, std::string> env = {
        {"WINEPREFIX", it->prefix_path.string()},
        {"WINEARCH", it->arch},
        {"WINEDEBUG", "-all"},
    };
    if (!wine.empty()) env["WINE"] = wine;
    emit("Running winetricks -q " + verb + " in " + it->prefix_path.string() + "...");
    int rc = run_argv_env({"winetricks", "-q", verb}, env);
    res.ok = (rc == 0);
    if (res.ok) {
        if (std::find(it->installed_components.begin(), it->installed_components.end(),
                      component) == it->installed_components.end())
            it->installed_components.push_back(component);
        save_all(all);
        res.message = "Installed '" + component + "' into bottle '" + it->name + "'.";
    } else {
        res.message = "winetricks -q " + verb + " exited with code " + std::to_string(rc) + ".";
    }
    return res;
}

AudioBridgeStatus inspect_audio_bridge_status() {
    AudioBridgeStatus st;
    st.pipewire_running = cmd_on_path("pw-cli") || cmd_on_path("pipewire");
    st.jack_available =
        cmd_on_path("pw-jack") || cmd_on_path("jackd") ||
        ::access("/usr/lib/x86_64-linux-gnu/libjack.so.0", F_OK) == 0;
    st.wineasio_present =
        ::access("/usr/lib/x86_64-linux-gnu/wine/x86_64-unix/wineasio64.dll.so", F_OK) == 0 ||
        ::access("/usr/lib/wine/x86_64-unix/wineasio64.dll.so", F_OK) == 0 ||
        ::access("/usr/lib/x86_64-linux-gnu/wine/wineasio.dll.so", F_OK) == 0 ||
        ::access("/usr/local/lib/wine/x86_64-unix/wineasio64.dll.so", F_OK) == 0;

    if (st.wineasio_present && (st.pipewire_running || st.jack_available)) {
        st.summary = "Pro-Audio ASIO ready (PipeWire/JACK + WineASIO detected)";
    } else if (st.pipewire_running || st.jack_available) {
        st.summary = "PipeWire/JACK present, WineASIO DLL not installed";
        st.fix_hint = "Install wineasio (e.g. pipewire-jack + wineasio) for low-latency DAW ASIO drivers.";
    } else {
        st.summary = "PipeWire/JACK & WineASIO not detected (optional, only needed for Pro Tools/Cubase/ASIO DAWs)";
        st.fix_hint = "Install pipewire-jack and wineasio for pro-audio ASIO apps.";
    }
    return st;
}

}  // namespace longene
