#pragma once
// PlugWine Windows Subsystem Translation Layer Manager.
// Catalogs, configures, and audits PlugWine's user-space Windows 10/11
// subsystem translators (WinRT, Shell/IFileOperation, DWM/Touch/DPI,
// GDI/dibdrv, AppModel/MSIX, Terminal Services, WebView2, Hardware IPC)
// so Windows desktop apps run natively under Wine without needing a KVM VM.
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace longene {

struct SubsystemInfo {
    std::string id;            // "winrt", "shell", "dwm", "gdi", "appmodel", "wts", "webview2", "hardware"
    std::string name;          // Human-friendly title
    std::string layer;         // "in-process-pe" | "runtime-policy" | "ipc-bridge"
    bool enabled = true;
    uint32_t pe_mask_bit = 0;  // Bit in PLUGWINE_SUBSYS (0 for host-side layers)
    std::vector<std::string> target_dlls;
    std::vector<std::string> translated_apis;
    std::string unblocks;      // Real-world apps / failure modes solved
};

struct SubsystemAuditReport {
    bool ok = false;
    std::string file_name;
    std::string arch;
    bool is_dotnet = false;
    std::vector<std::string> matched_subsystems;
    std::vector<std::string> matched_dlls;
    bool needs_tier4_kvm = false;
    std::string kvm_reason;
    std::string summary;
};

// Default config path ($XDG_CONFIG_HOME/longene-ng/subsystems.conf).
std::filesystem::path default_subsystems_config_path(
    const std::filesystem::path& config_dir_override = {});

// Return all PlugWine Windows subsystem translators with persisted enabled state.
std::vector<SubsystemInfo> list_subsystems(
    const std::filesystem::path& config_dir_override = {});

// Toggle a single subsystem (or "all") and persist to subsystems.conf.
// Returns false if id is unknown.
bool set_subsystem_enabled(
    const std::string& id, bool enabled,
    const std::filesystem::path& config_dir_override = {});

// Build the PLUGWINE_SUBSYS environment variable value ("all", "none", or
// comma-separated list of active in-process PE translator IDs).
std::string build_plugwine_subsys_env(
    const std::filesystem::path& config_dir_override = {});

// Inspect a Windows PE (.exe/.dll) import table and report which PlugWine
// subsystem translators will engage automatically vs whether KVM is required.
SubsystemAuditReport audit_subsystems_for_pe(
    const std::filesystem::path& pe_path,
    const std::filesystem::path& config_dir_override = {});

// Parse sibling <exe>.config (<probing privatePath="..."/>) and nested SxS
// private assembly folders (e.g., Autodesk ODIS\odis.bs.win, ODIS\odis.bs.wx)
// that Wine's actctx loader ignores, returning safe existing directories.
std::vector<std::filesystem::path> resolve_exe_probing_paths(
    const std::filesystem::path& exe_path);

// Build a Windows-formatted semicolon-separated WINEPATH (Z:\...) merging
// extra directories, auto-resolved <exe>.config probing paths, and existing WINEPATH.
std::string build_winepath_for_exe(
    const std::filesystem::path& exe_path,
    const std::vector<std::filesystem::path>& extra_dirs = {},
    const std::string& existing_winepath = "");

}  // namespace longene
