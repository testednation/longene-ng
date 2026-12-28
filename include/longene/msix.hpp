#pragma once
// PlugWine Safe MSIX / AppX Unpacker & App Registration.
// Unpacks Windows Store / Windows App SDK .msix & .appx packages (Affinity V2,
// modern Windows desktop tools) without requiring Add-AppxPackage or Microsoft
// Store, parses AppxManifest.xml, and registers runnable .exe entry points.
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace longene {

struct MsixAppEntry {
    std::string id;
    std::string executable;    // relative path inside package, e.g. "App/MyApp.exe"
    std::string display_name;
    std::string parameters;    // optional uap10:Parameters launch args (e.g., '/language "en-US"')
};

struct MsixManifestInfo {
    bool ok = false;
    std::string identity_name;
    std::string publisher;
    std::string version;
    std::string architecture;
    std::string display_name;
    std::string publisher_display_name;
    bool has_vfs = false;
    bool has_registry_dat = false;
    std::vector<MsixAppEntry> applications;
    std::string error;
};

struct MsixUnpackResult {
    bool ok = false;
    MsixManifestInfo manifest;
    std::filesystem::path out_dir;
    std::vector<std::filesystem::path> exe_paths;
    std::filesystem::path registry_reg_file;  // exported plugwine-msix-registry.reg if Registry.dat found
    size_t registry_values_exported = 0;
    std::string saved_app_id;  // populated when save_to_library == true
    std::string message;
};

std::filesystem::path default_msix_root();

// Pure XML parser for AppxManifest.xml (zero external dependencies).
MsixManifestInfo parse_appx_manifest(const std::string& xml);

// Export a Windows binary regf hive (MSIX Registry.dat / User.dat) into a
// Wine-importable Windows Registry Editor Version 5.00 (.reg) file, expanding
// MSIX VFS tokens like [{ProgramFilesX64}] to the unpacked VFS folder.
bool export_msix_registry_dat(const std::filesystem::path& hive_path,
                              const std::filesystem::path& vfs_root,
                              const std::filesystem::path& out_reg_file,
                              size_t& out_values_exported,
                              std::string* out_error = nullptr);

// Inspect an .msix / .appx / .adix file from raw bytes without modifying the app library.
MsixManifestInfo inspect_msix_bytes(const std::vector<uint8_t>& bytes,
                                    const std::string& filename);

// Safely unpack an .msix / .appx / .adix package (including ZIP64 packages,
// URL-decoded VFS/ paths, and Registry.dat hive export) into out_dir,
// parse AppxManifest.xml, locate runnable .exe entry points, and optionally save
// the primary executable into PlugWine's AppLibrary ("My Apps").
MsixUnpackResult unpack_msix_bytes(const std::vector<uint8_t>& bytes,
                                   const std::string& filename,
                                   const std::filesystem::path& out_dir = {},
                                   bool save_to_library = false,
                                   const std::string& wine_prefix = "");

MsixUnpackResult unpack_msix_file(const std::filesystem::path& msix_path,
                                  const std::filesystem::path& out_dir = {},
                                  bool save_to_library = false,
                                  const std::string& wine_prefix = "");

}  // namespace longene
