#pragma once
// PlugWine saved Windows app library ("My Apps") and desktop shortcut creator.
// Persists user-configured Windows .exe entries (prefix, bridge DLLs toggle,
// arguments) so beginners launch their apps in 1 click without typing paths.
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace longene {

struct SavedApp {
    std::string id;
    std::string name;
    std::string exe_path;
    std::string wine_prefix;   // optional custom WINEPREFIX
    std::string extra_args;    // optional CLI arguments
    bool bridge_dlls = true;   // auto-wire winusb/hid/setupapi Wine shims
};

std::filesystem::path default_app_library_path();

class AppLibrary {
  public:
    explicit AppLibrary(std::filesystem::path db_path = default_app_library_path());

    std::vector<SavedApp> list() const;
    std::optional<SavedApp> find(const std::string& id) const;
    SavedApp save(SavedApp app);
    bool remove(const std::string& id);

    const std::filesystem::path& path() const { return path_; }

  private:
    std::filesystem::path path_;
    bool write_all(const std::vector<SavedApp>& apps) const;
};

// Create a Linux Applications Menu .desktop launcher for a saved Windows app.
// Returns the created .desktop path on success, or empty string on error (err set).
std::filesystem::path create_app_desktop_shortcut(
    const SavedApp& app, const std::string& plugwine_bin, std::string& err,
    const std::filesystem::path& applications_dir = {});

}  // namespace longene
