#include "longene/webview2.hpp"

#include "longene/installer.hpp"
#include "longene/wine_installer.hpp"

#include <cstdlib>
#include <fstream>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace longene {
namespace {

constexpr const char* kChromiumWineArgs =
    "--no-sandbox --disable-gpu --disable-gpu-compositing --disable-gpu-sandbox "
    "--disable-software-rasterizer --disable-direct-composition";

std::string win_escape_reg(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else out.push_back(c);
    }
    return out;
}

fs::path find_msedgewebview2(const fs::path& root) {
    std::error_code ec;
    if (!fs::exists(root, ec)) return {};
    if (fs::is_regular_file(root / "msedgewebview2.exe", ec)) return root;
    for (const auto& e : fs::recursive_directory_iterator(
             root, fs::directory_options::skip_permission_denied, ec)) {
        if (e.is_regular_file(ec) && e.path().filename() == "msedgewebview2.exe")
            return e.path().parent_path();
    }
    return {};
}

bool read_file_bytes(const fs::path& p, std::vector<uint8_t>& out) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return false;
    out.assign(std::istreambuf_iterator<char>(in), {});
    return true;
}

int run_argv_quiet(const std::vector<std::string>& argv_s,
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

}  // namespace

fs::path resolve_wine_prefix(const fs::path& override_prefix) {
    if (!override_prefix.empty()) return override_prefix;
    if (const char* wp = std::getenv("WINEPREFIX"); wp && *wp) return fs::path(wp);
    const char* home = std::getenv("HOME");
    return fs::path(home && *home ? home : "/tmp") / ".wine";
}

WebView2Status inspect_webview2_status(const fs::path& wine_prefix) {
    WebView2Status st;
    st.wine_prefix = resolve_wine_prefix(wine_prefix);
    st.fixed_runtime_dir =
        st.wine_prefix / "drive_c" / "Program Files" / "PlugWine" / "WebView2Fixed";
    st.reg_file = st.wine_prefix / "plugwine-webview2.reg";

    std::error_code ec;
    fs::path exe_dir = find_msedgewebview2(st.fixed_runtime_dir);
    if (exe_dir.empty()) {
        // Also check standard Evergreen location inside prefix.
        exe_dir = find_msedgewebview2(
            st.wine_prefix / "drive_c" / "Program Files (x86)" / "Microsoft" /
            "EdgeWebView" / "Application");
    }
    if (!exe_dir.empty()) {
        st.fixed_runtime_present = true;
        st.fixed_runtime_dir = exe_dir;
    }
    st.reg_workaround_present = fs::exists(st.reg_file, ec);

    if (st.fixed_runtime_present && st.reg_workaround_present) {
        st.summary = "WebView2 runtime present + Wine Chromium sandbox workaround active";
    } else if (st.reg_workaround_present) {
        st.summary = "Wine WebView2 sandbox/GPU fix active (no fixed runtime .cab unpacked yet)";
        st.next_step =
            "Optional: pass Microsoft Edge WebView2 Fixed Version .cab to "
            "'plugwine webview2 setup --cab <file.cab>' for apps that don't bundle WebView2.";
    } else {
        st.summary = "WebView2 Wine fix not applied yet (black login windows possible in Quicken/CAD apps)";
        st.next_step = "Run 'plugwine webview2 setup' or click 'Fix WebView2' in the GUI.";
    }
    return st;
}

WebView2SetupResult configure_webview2_for_prefix(
    const fs::path& wine_prefix, const fs::path& fixed_cab_or_dir,
    bool dry_run, const std::function<void(const std::string&)>& on_log) {
    WebView2SetupResult res;
    res.dry_run = dry_run;
    fs::path pfx = resolve_wine_prefix(wine_prefix);
    fs::path fixed_root =
        pfx / "drive_c" / "Program Files" / "PlugWine" / "WebView2Fixed";
    res.fixed_runtime_dir = fixed_root;
    res.reg_file = pfx / "plugwine-webview2.reg";

    auto emit = [&](const std::string& line) {
        if (on_log) on_log(line);
    };

    std::string win_browser_folder;
    std::error_code ec;
    if (!fixed_cab_or_dir.empty()) {
        if (!fs::exists(fixed_cab_or_dir, ec)) {
            res.message = "WebView2 archive or folder not found: " + fixed_cab_or_dir.string();
            return res;
        }
        if (fs::is_directory(fixed_cab_or_dir, ec)) {
            fs::path found = find_msedgewebview2(fixed_cab_or_dir);
            if (!dry_run) {
                fs::create_directories(fixed_root, ec);
                fs::copy(fixed_cab_or_dir, fixed_root,
                         fs::copy_options::recursive | fs::copy_options::overwrite_existing, ec);
                found = find_msedgewebview2(fixed_root);
            }
            if (!found.empty()) {
                res.fixed_runtime_dir = found;
                emit("Using WebView2 Fixed Runtime folder: " + found.string());
            }
        } else {
            // Safely unpack .cab or .zip without executing vendor setup code.
            std::vector<uint8_t> bytes;
            if (!read_file_bytes(fixed_cab_or_dir, bytes)) {
                res.message = "Could not read WebView2 archive: " + fixed_cab_or_dir.string();
                return res;
            }
            if (!dry_run) {
                ExtractOptions opts;
                opts.force = true;
                auto ex = extract_installer(bytes, fixed_cab_or_dir.filename().string(),
                                            fixed_root.string(), opts);
                if (!ex.ok) {
                    res.message = "Could not unpack WebView2 archive: " + ex.explanation;
                    return res;
                }
                emit("Safely unpacked " + std::to_string(ex.extracted_files.size()) +
                     " files into " + fixed_root.string());
                fs::path found = find_msedgewebview2(fixed_root);
                if (!found.empty()) res.fixed_runtime_dir = found;
            } else {
                emit("[dry-run] Would safely unpack " + fixed_cab_or_dir.filename().string() +
                     " into " + fixed_root.string());
            }
        }
    }

    // Build Windows path under C:\ if fixed runtime exists.
    fs::path found_now = find_msedgewebview2(res.fixed_runtime_dir);
    if (!found_now.empty()) {
        res.fixed_runtime_dir = found_now;
        fs::path rel = fs::relative(found_now, pfx / "drive_c", ec);
        if (!ec && !rel.empty()) {
            std::string s = "C:\\" + rel.string();
            for (char& ch : s)
                if (ch == '/') ch = '\\';
            win_browser_folder = s;
        }
    }

    std::ostringstream reg;
    reg << "Windows Registry Editor Version 5.00\r\n\r\n"
        << "; Generated by PlugWine — fixes black WebView2 login panels under Wine\r\n"
        << "; Scopes dcomp disable strictly to msedgewebview2.exe so host apps that\r\n"
        << "; statically import dcomp.dll (e.g., Affinity Studio) keep builtin dcomp.\r\n"
        << "[HKEY_CURRENT_USER\\Software\\Policies\\Microsoft\\Edge\\WebView2\\AdditionalBrowserArguments]\r\n"
        << "\"*\"=\"" << win_escape_reg(kChromiumWineArgs) << "\"\r\n\r\n"
        << "[HKEY_LOCAL_MACHINE\\Software\\Policies\\Microsoft\\Edge\\WebView2\\AdditionalBrowserArguments]\r\n"
        << "\"*\"=\"" << win_escape_reg(kChromiumWineArgs) << "\"\r\n\r\n"
        << "[HKEY_CURRENT_USER\\Software\\Wine\\DllOverrides]\r\n"
        << "\"dcomp\"=-\r\n\r\n"
        << "[HKEY_CURRENT_USER\\Software\\Wine\\AppDefaults\\msedgewebview2.exe\\DllOverrides]\r\n"
        << "\"dcomp\"=\"\"\r\n";
    if (!win_browser_folder.empty()) {
        reg << "\r\n[HKEY_CURRENT_USER\\Software\\Policies\\Microsoft\\Edge\\WebView2\\BrowserExecutableFolder]\r\n"
            << "\"*\"=\"" << win_escape_reg(win_browser_folder) << "\"\r\n";
    }

    if (dry_run) {
        res.ok = true;
        res.message = "[dry-run] Would write " + res.reg_file.string() +
                      " with Chromium --no-sandbox/--disable-gpu Wine WebView2 policy keys" +
                      (win_browser_folder.empty() ? "" : " and BrowserExecutableFolder=" + win_browser_folder) + ".";
        emit(res.message);
        return res;
    }

    fs::create_directories(pfx, ec);
    {
        std::ofstream out(res.reg_file, std::ios::binary);
        if (!out) {
            res.message = "Could not write " + res.reg_file.string();
            return res;
        }
        out << reg.str();
    }
    emit("Wrote WebView2 Wine registry patch: " + res.reg_file.string());

    // Apply via Wine regedit if Wine is available.
    std::string wine = find_wine_binary();
    if (!wine.empty()) {
        std::map<std::string, std::string> env = {
            {"WINEPREFIX", pfx.string()},
            {"WINEDEBUG", "-all"},
            {"WINEDLLOVERRIDES", "mscoree,mshtml="},
        };
        int rc = run_argv_quiet({wine, "regedit", "/S", res.reg_file.string()}, env);
        if (rc == 0) {
            emit("Applied WebView2 policy keys to Wine prefix via regedit.");
        } else {
            emit("Note: regedit returned " + std::to_string(rc) +
                 "; PlugWine also injects WEBVIEW2_* env vars automatically at launch.");
        }
    }

    res.ok = true;
    res.message = "WebView2 Wine compatibility fix applied to " + pfx.string() +
                  (win_browser_folder.empty()
                       ? " (Chromium --no-sandbox/--disable-gpu policy + per-app dcomp override)."
                       : " (Fixed Runtime: " + win_browser_folder + ").");
    return res;
}

std::map<std::string, std::string> webview2_launch_env(const fs::path& wine_prefix) {
    std::map<std::string, std::string> env;
    env["WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"] = kChromiumWineArgs;
    fs::path pfx = resolve_wine_prefix(wine_prefix);
    fs::path fixed_root =
        pfx / "drive_c" / "Program Files" / "PlugWine" / "WebView2Fixed";
    fs::path found = find_msedgewebview2(fixed_root);
    if (!found.empty()) {
        std::error_code ec;
        fs::path rel = fs::relative(found, pfx / "drive_c", ec);
        if (!ec && !rel.empty()) {
            std::string win_path = "C:\\" + rel.string();
            for (char& ch : win_path)
                if (ch == '/') ch = '\\';
            env["WEBVIEW2_BROWSER_EXECUTABLE_FOLDER"] = win_path;
        }
    }
    return env;
}

bool ensure_webview2_appdefault_dcomp(const fs::path& wine_prefix) {
    fs::path pfx = resolve_wine_prefix(wine_prefix);
    std::error_code ec;
    fs::path user_reg = pfx / "user.reg";
    if (fs::is_regular_file(user_reg, ec)) {
        std::ifstream in(user_reg, std::ios::binary);
        if (in) {
            std::ostringstream ss;
            ss << in.rdbuf();
            std::string content = ss.str();
            bool has_appdefault =
                content.find("[Software\\\\Wine\\\\AppDefaults\\\\msedgewebview2.exe\\\\DllOverrides]") !=
                    std::string::npos;
            // Check whether a stale global "dcomp"="" override exists under [Software\\Wine\\DllOverrides]
            bool has_global_dcomp = false;
            size_t gpos = content.find("[Software\\\\Wine\\\\DllOverrides]");
            if (gpos != std::string::npos) {
                size_t next_sec = content.find("\n[", gpos + 1);
                std::string sec = content.substr(
                    gpos, next_sec == std::string::npos ? std::string::npos : next_sec - gpos);
                if (sec.find("\"dcomp\"=\"\"") != std::string::npos)
                    has_global_dcomp = true;
            }
            if (has_appdefault && !has_global_dcomp) return true;
        }
    }

    fs::path reg_patch = pfx / "plugwine-webview2-dcomp.reg";
    fs::create_directories(pfx, ec);
    {
        std::ofstream out(reg_patch, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out << "Windows Registry Editor Version 5.00\r\n\r\n"
            << "[HKEY_CURRENT_USER\\Software\\Wine\\DllOverrides]\r\n"
            << "\"dcomp\"=-\r\n\r\n"
            << "[HKEY_CURRENT_USER\\Software\\Wine\\AppDefaults\\msedgewebview2.exe\\DllOverrides]\r\n"
            << "\"dcomp\"=\"\"\r\n";
    }
    std::string wine = find_wine_binary();
    if (wine.empty()) return true;
    std::map<std::string, std::string> env = {
        {"WINEPREFIX", pfx.string()},
        {"WINEDEBUG", "-all"},
        {"WINEDLLOVERRIDES", "mscoree,mshtml="},
    };
    int rc = run_argv_quiet({wine, "regedit", "/S", reg_patch.string()}, env);
    return rc == 0;
}

}  // namespace longene
