#pragma once
// Inline Wine detection and 1-click installer for Longene-ng.
// Supports:
//   1. Finding system Wine (PATH) OR a portable Wine installed under
//      ~/.local/share/longene-ng/wine/bin/wine (no root required).
//   2. Detecting the host Linux package manager (apt, dnf, pacman, zypper)
//      and building a safe argv install plan (pkexec / sudo).
//   3. Downloading and unpacking a portable Wine build (x86_64 or i386)
//      inline when the user has no root password or wants a self-contained setup.
#include <filesystem>
#include <functional>
#include <string>
#include <vector>

namespace longene {

struct WineInstallPlan {
    bool wine_installed = false;
    std::string wine_path;                 // resolved binary if installed
    std::string distro_manager;            // "apt", "dnf", "pacman", "zypper", or ""
    std::vector<std::string> system_cmd;   // e.g. {"pkexec", "apt-get", "install", "-y", "wine"}
    std::string portable_url;              // direct tar.xz portable Wine build URL
    std::filesystem::path portable_dir;    // ~/.local/share/longene-ng/wine
    std::string summary;                   // plain-language description for beginners
};

struct WineInstallResult {
    bool ok = false;
    std::string wine_path;
    std::string message;
};

using WineLogCallback = std::function<void(const std::string& line)>;

// Default portable Wine directory: $LONGENE_HOME/wine or ~/.local/share/longene-ng/wine.
std::filesystem::path default_portable_wine_dir();

// Locate Wine on PATH or inside default_portable_wine_dir(). Returns "" if not found.
std::string find_wine_binary(
    const std::filesystem::path& portable_dir = default_portable_wine_dir(),
    const char* path_override = nullptr);

// Inspect host tools and build the safest 1-click install plan (pure / read-only).
WineInstallPlan detect_wine_install_plan(
    const std::filesystem::path& portable_dir = default_portable_wine_dir(),
    const char* path_override = nullptr);

// Execute the system package-manager install (via pkexec or passwordless sudo).
WineInstallResult install_wine_system(const WineInstallPlan& plan,
                                      WineLogCallback on_log = nullptr);

// Download & extract a self-contained portable Wine build into plan.portable_dir
// (no root password needed).
WineInstallResult install_wine_portable(const WineInstallPlan& plan,
                                        WineLogCallback on_log = nullptr);

// Unified 1-click installer: tries system package manager unless prefer_portable
// is true (or no system manager/elevation is available), then falls back to portable.
WineInstallResult install_wine_auto(bool prefer_portable = false,
                                    WineLogCallback on_log = nullptr);

}  // namespace longene
