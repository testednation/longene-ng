#pragma once
// PlugWine App Bottles & Recipes (open-source CrossOver CrossTies equivalent).
// Manages isolated per-app Wine prefixes with curated recipes for CAD, finance,
// creative/MSIX, ASIO audio DAW, industrial/dongle, and legacy 32-bit apps,
// plus 1-click component setup (vcrun, dotnet, corefonts, dxvk, webview2,
// wineasio).
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace longene {

struct AppRecipe {
    std::string id;               // e.g. "cad-solidworks", "finance-quicken"
    std::string name;             // human-friendly title
    std::string category;         // "CAD", "Finance", "Creative", "Audio", "Industrial", "Legacy"
    std::string arch;             // "win64" or "win32"
    std::string windows_version;  // "win10", "win11", "win7"
    std::vector<std::string> components;  // vcrun2022, dotnet48, corefonts, dxvk, webview2-fixed, wineasio
    bool bridge_dlls = true;
    std::string description;
};

struct Bottle {
    std::string id;
    std::string name;
    std::filesystem::path prefix_path;
    std::string arch = "win64";
    std::string windows_version = "win10";
    std::string recipe_id;
    std::vector<std::string> installed_components;
    bool webview2_fix = false;
    bool bridge_dlls = true;
};

struct BottleActionResult {
    bool ok = false;
    bool dry_run = false;
    std::string message;
    std::vector<std::string> steps;
};

std::filesystem::path default_bottles_root();
std::vector<AppRecipe> builtin_app_recipes();
std::optional<AppRecipe> find_app_recipe(const std::string& recipe_id);

class BottleManager {
  public:
    explicit BottleManager(std::filesystem::path root = default_bottles_root());

    std::vector<Bottle> list() const;
    std::optional<Bottle> find(const std::string& id_or_name) const;

    // Create a new isolated bottle (optionally seeded from a recipe).
    // Automatically creates the prefix directory and applies WebView2 fix if
    // the recipe includes "webview2-fixed" and dry_run == false.
    Bottle create(const std::string& name, const std::string& recipe_id = "",
                  const std::string& arch_override = "",
                  const std::string& winver_override = "",
                  bool dry_run = false);

    bool remove(const std::string& id, bool delete_files = false);

    // Install a component into a bottle:
    //   "webview2-fixed", "vcrun2022", "vcrun2015", "dotnet48", "dotnet8",
    //   "corefonts", "dxvk", "wineasio"
    BottleActionResult install_component(
        const std::string& bottle_id, const std::string& component,
        bool dry_run = false,
        const std::function<void(const std::string&)>& on_log = {});

    const std::filesystem::path& root() const { return root_; }

  private:
    std::filesystem::path root_;
    std::filesystem::path db_file() const { return root_ / "bottles.ini"; }
    bool save_all(const std::vector<Bottle>& bottles) const;
};

// Detect PipeWire/JACK + WineASIO readiness for pro-audio DAWs.
struct AudioBridgeStatus {
    bool pipewire_running = false;
    bool jack_available = false;
    bool wineasio_present = false;
    std::string summary;
    std::string fix_hint;
};

AudioBridgeStatus inspect_audio_bridge_status();

}  // namespace longene
