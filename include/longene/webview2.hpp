#pragma once
// PlugWine WebView2 Fixed-Version & Wine Compatibility Helper.
// Fixes black login screens and Evergreen updater failures in apps that embed
// Microsoft Edge WebView2 under Wine (Quicken Classic, SOLIDWORKS, Solid Edge,
// modern SaaS/OAuth sign-in dialogs).
#include <filesystem>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace longene {

struct WebView2Status {
    std::filesystem::path wine_prefix;
    std::filesystem::path fixed_runtime_dir;  // <prefix>/drive_c/Program Files/PlugWine/WebView2Fixed
    std::filesystem::path reg_file;           // <prefix>/plugwine-webview2.reg
    bool fixed_runtime_present = false;       // msedgewebview2.exe found
    bool reg_workaround_present = false;      // plugwine-webview2.reg staged/applied
    std::string summary;
    std::string next_step;
};

struct WebView2SetupResult {
    bool ok = false;
    bool dry_run = false;
    std::filesystem::path reg_file;
    std::filesystem::path fixed_runtime_dir;
    std::string message;
};

std::filesystem::path resolve_wine_prefix(const std::filesystem::path& override_prefix = {});

WebView2Status inspect_webview2_status(const std::filesystem::path& wine_prefix = {});

// Generate the Wine-safe WebView2 registry file (disables Chromium GPU/sandbox
// deadlock under Wine and optionally points BrowserExecutableFolder to a fixed
// runtime), optionally unpack a user-supplied Fixed Version .cab/.zip archive,
// and apply via Wine regedit when dry_run == false.
WebView2SetupResult configure_webview2_for_prefix(
    const std::filesystem::path& wine_prefix = {},
    const std::filesystem::path& fixed_cab_or_dir = {},
    bool dry_run = false,
    const std::function<void(const std::string&)>& on_log = {});

// Environment variables to inject into Wine child processes so embedded
// WebView2 controls render cleanly instead of showing a black rectangle.
std::map<std::string, std::string> webview2_launch_env(
    const std::filesystem::path& wine_prefix = {});

// Ensure Wine disables dcomp.dll ONLY for msedgewebview2.exe via
// HKCU\Software\Wine\AppDefaults\msedgewebview2.exe\DllOverrides (and clears
// any stale global dcomp="" override) so host apps that statically import
// dcomp.dll (e.g. Affinity Studio / Serif.WinRT.dll) keep Wine's builtin dcomp.
bool ensure_webview2_appdefault_dcomp(
    const std::filesystem::path& wine_prefix = {});

}  // namespace longene
