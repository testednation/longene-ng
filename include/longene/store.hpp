#pragma once
// M2: the driver store. Installing a driver package copies it into a
// per-user store, records a SHA-256 hash of every file (hash pinning),
// and refuses to silently accept a changed package under the same
// identity. Beginners see plain language; the hashes are for safety:
// if a stored driver file is ever modified, verify() says so.
#include "longene/inf.hpp"
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace longene {

struct StoredDriver {
    std::string id;                    // directory name inside the store
    std::filesystem::path path;        // stored package directory
    DriverPackageInfo info;
    std::string package_hash;          // SHA-256 over sorted file hashes
    std::map<std::string, std::string> file_hashes;  // relative path -> sha256
};

// $LONGENE_HOME/driver-store, else ~/.local/share/longene-ng/driver-store
std::filesystem::path default_store_path();

class DriverStore {
  public:
    explicit DriverStore(std::filesystem::path root) : root_(std::move(root)) {}
    const std::filesystem::path& root() const { return root_; }

    struct InstallResult {
        bool ok = false;
        bool already_installed = false;
        std::string message;  // plain language, beginner-safe
        std::optional<StoredDriver> driver;
    };
    // Validate + copy + hash-pin a package directory.
    InstallResult install(const std::filesystem::path& source_dir,
                          bool force = false);

    std::vector<StoredDriver> list() const;
    // Drivers whose INF claims this USB device, exact matches first.
    std::vector<StoredDriver> find_for_usb(uint16_t vendor_id,
                                           uint16_t product_id) const;
    // Re-hash stored files; false if anything changed since install.
    bool verify(const StoredDriver& driver, std::string& problem) const;

  private:
    std::filesystem::path root_;
};

}  // namespace longene
