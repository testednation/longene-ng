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
    std::string executable;    // relative path inside package, e.g. "App\\MyApp.exe"
    std::string display_name;
};

struct MsixManifestInfo {
    bool ok = false;
    std::string identity_name;
    std::string publisher;
    std::string version;
    std::string architecture;
    std::string display_name;
    std::string publisher_display_name;
    std::vector<MsixAppEntry> applications;
    std::string error;
};

struct MsixUnpackResult {
    bool ok = false;
    MsixManifestInfo manifest;
    std::filesystem::path out_dir;
    std::vector<std::filesystem::path> exe_paths;
    std::string saved_app_id;  // populated when save_to_library == true
    std::string message;
};

std::filesystem::path default_msix_root();

// Pure XML parser for AppxManifest.xml (zero external dependencies).
MsixManifestInfo parse_appx_manifest(const std::string& xml);

// Inspect an .msix / .appx file from raw bytes (extracts into a temp dir or
// reads AppxManifest.xml) without modifying the user's app library.
MsixManifestInfo inspect_msix_bytes(const std::vector<uint8_t>& bytes,
                                    const std::string& filename);

// Safely unpack an .msix / .appx package into out_dir (or default_msix_root()/<id>),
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
